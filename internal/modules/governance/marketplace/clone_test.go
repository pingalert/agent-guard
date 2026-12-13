package marketplace

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const (
	unitTenant  = "01999999-0000-7000-8000-000000000101"
	otherTenant = "01999999-0000-7000-8000-000000000102"
	unitActor   = "01999999-0000-7000-8000-0000000001aa"
	unitRequest = "01999999-0000-7000-8000-0000000001b1"
	unitTrace   = "0123456789abcdef0123456789abcdef"
	unitSpan    = "0123456789abcdef"
)

// --- fixtures ------------------------------------------------------------------------

type agentFixture struct {
	Name               string `json:"name"`
	Origin             string `json:"origin"`
	AttachmentMode     string `json:"attachment_mode"`
	ControlMode        string `json:"control_mode"`
	ObservationTraces  string `json:"observation_traces"`
	SponsorPrincipalID string `json:"sponsor_principal_id"`
}

type versionFixture struct {
	ArtifactDigest string `json:"artifact_digest"`
	ConfigDigest   string `json:"config_digest"`
}

type cloneFixture struct {
	Agent         agentFixture      `json:"agent"`
	PinnedVersion versionFixture    `json:"pinned_version"`
	LiveVersion   versionFixture    `json:"live_version"`
	SBOMBase64    string            `json:"sbom_base64"`
	TrustedKeys   map[string]string `json:"trusted_keys"`
	Approve       map[string]string `json:"approve"`
	Clone         map[string]string `json:"clone"`
	Expect        struct {
		ArtifactDigest    string `json:"artifact_digest"`
		ConfigDigest      string `json:"config_digest"`
		NotArtifactDigest string `json:"not_artifact_digest"`
		AttachmentMode    string `json:"attachment_mode"`
		ControlMode       string `json:"control_mode"`
		ObservationTraces string `json:"observation_traces"`
	} `json:"expect"`
}

type driveByFixture struct {
	Operations               []string `json:"operations"`
	ForbiddenSpanSubstrings  []string `json:"forbidden_span_substrings"`
	ForbiddenModulePackages  []string `json:"forbidden_module_packages"`
	ForbiddenImports         []string `json:"forbidden_imports"`
	ForbiddenRegistryMethods []string `json:"forbidden_registry_methods"`
	Expect                   struct {
		ExecuteSpans         int `json:"execute_spans"`
		OutboundHTTPRequests int `json:"outbound_http_requests"`
		AgentRuns            int `json:"agent_runs"`
		MinMarketplaceSpans  int `json:"min_marketplace_spans"`
	} `json:"expect"`
}

func loadJSON(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err = dec.Decode(into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// --- in-memory registry (the agent registry's public service surface) ----------------

type fakeRegistry struct {
	mu       sync.Mutex
	agents   map[string]agent.Agent // tenant/id
	versions map[string][]agent.AgentVersion
	calls    []string
	ids      func() string
}

func newFakeRegistry(ids func() string) *fakeRegistry {
	return &fakeRegistry{agents: map[string]agent.Agent{}, versions: map[string][]agent.AgentVersion{}, ids: ids}
}

func tenantOf(ctx context.Context) string {
	scope, _ := tenancy.FromContext(ctx)
	return scope.TenantID
}

func (r *fakeRegistry) seed(tenant string, in agentFixture) agent.Agent {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := agent.Agent{ID: types.AgentID(r.ids()), TenantID: types.TenantID(tenant), Name: in.Name, Origin: in.Origin,
		AttachmentMode: in.AttachmentMode, ControlMode: in.ControlMode, ObservationTraces: in.ObservationTraces,
		SponsorPrincipalID: types.PrincipalID(in.SponsorPrincipalID), QualifyEligible: in.AttachmentMode != "discovered", Version: 1}
	r.agents[tenant+"/"+string(a.ID)] = a
	return a
}

func (r *fakeRegistry) seedVersion(tenant string, id types.AgentID, in versionFixture) agent.AgentVersion {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := tenant + "/" + string(id)
	v := agent.AgentVersion{ID: types.AgentVersionID(r.ids()), AgentID: id, Ordinal: len(r.versions[key]) + 1, ArtifactDigest: in.ArtifactDigest, ConfigDigest: in.ConfigDigest}
	r.versions[key] = append(r.versions[key], v)
	return v
}

func (r *fakeRegistry) Get(ctx context.Context, id types.AgentID) (agent.Agent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "Get")
	a, ok := r.agents[tenantOf(ctx)+"/"+string(id)]
	if !ok {
		return agent.Agent{}, agent.ErrNotFound
	}
	return a, nil
}

func (r *fakeRegistry) GetVersion(ctx context.Context, agentID types.AgentID, id types.AgentVersionID) (agent.AgentVersion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "GetVersion")
	for _, v := range r.versions[tenantOf(ctx)+"/"+string(agentID)] {
		if v.ID == id {
			return v, nil
		}
	}
	return agent.AgentVersion{}, agent.ErrNotFound
}

func (r *fakeRegistry) Create(ctx context.Context, in agent.AgentInput) (agent.Agent, error) {
	r.mu.Lock()
	r.calls = append(r.calls, "Create")
	r.mu.Unlock()
	return r.seed(tenantOf(ctx), agentFixture{Name: in.Name, Origin: in.Origin, AttachmentMode: in.AttachmentMode, ControlMode: in.ControlMode,
		ObservationTraces: in.ObservationTraces, SponsorPrincipalID: string(in.SponsorPrincipalID)}), nil
}

func (r *fakeRegistry) CreateVersion(ctx context.Context, agentID types.AgentID, in agent.VersionInput) (agent.AgentVersion, error) {
	r.mu.Lock()
	r.calls = append(r.calls, "CreateVersion")
	_, ok := r.agents[tenantOf(ctx)+"/"+string(agentID)]
	r.mu.Unlock()
	if !ok {
		return agent.AgentVersion{}, agent.ErrNotFound
	}
	return r.seedVersion(tenantOf(ctx), agentID, versionFixture{ArtifactDigest: in.ArtifactDigest, ConfigDigest: in.ConfigDigest}), nil
}

func (r *fakeRegistry) latest(tenant string, id types.AgentID) agent.AgentVersion {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.versions[tenant+"/"+string(id)]
	return list[len(list)-1]
}

func (r *fakeRegistry) versionsOf(tenant string, id types.AgentID) []agent.AgentVersion {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]agent.AgentVersion(nil), r.versions[tenant+"/"+string(id)]...)
}

// --- in-memory store (same contract as the Postgres store; one writer at a time) -----

type memEvent struct{ eventType, key, hash string }

type memState struct {
	listings map[string]Listing // tenant/id
	keys     map[string]string  // tenant/key -> listing id
	clones   map[string]Clone
	cloneKey map[string]string
	hashes   map[string]string // clone id -> request hash
	events   map[string][]memEvent
	audits   int
}

type memStore struct {
	mu    sync.Mutex
	state memState
}

func newMemStore() *memStore {
	return &memStore{state: memState{listings: map[string]Listing{}, keys: map[string]string{}, clones: map[string]Clone{},
		cloneKey: map[string]string{}, hashes: map[string]string{}, events: map[string][]memEvent{}}}
}

type memTx struct {
	store  *memStore
	tenant string
	s      memState
	done   bool
}

func copyState(in memState) memState {
	out := memState{listings: map[string]Listing{}, keys: map[string]string{}, clones: map[string]Clone{}, cloneKey: map[string]string{},
		hashes: map[string]string{}, events: map[string][]memEvent{}, audits: in.audits}
	for k, v := range in.listings {
		v.Components = append([]Component(nil), v.Components...)
		out.listings[k] = v
	}
	for k, v := range in.keys {
		out.keys[k] = v
	}
	for k, v := range in.clones {
		out.clones[k] = v
	}
	for k, v := range in.cloneKey {
		out.cloneKey[k] = v
	}
	for k, v := range in.hashes {
		out.hashes[k] = v
	}
	for k, v := range in.events {
		out.events[k] = append([]memEvent(nil), v...)
	}
	return out
}

func (m *memStore) begin(ctx context.Context, _ bool, _ string) (storeTx, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, ErrUnavailable
	}
	m.mu.Lock()
	return &memTx{store: m, tenant: scope.TenantID, s: copyState(m.state)}, nil
}

func (t *memTx) commit() error {
	if t.done {
		return ErrUnavailable
	}
	t.store.state, t.done = t.s, true
	t.store.mu.Unlock()
	return nil
}

func (t *memTx) rollback() {
	if !t.done {
		t.done = true
		t.store.mu.Unlock()
	}
}

func (t *memTx) k(id string) string { return t.tenant + "/" + id }

func (t *memTx) eventForKey(key string) (string, string, bool, error) {
	for _, e := range t.s.events[t.tenant] {
		if e.key == key {
			return e.eventType, e.hash, true, nil
		}
	}
	return "", "", false, nil
}

func (t *memTx) insertListing(l Listing, key string) error {
	if _, dup := t.s.keys[t.k(key)]; dup {
		return ErrConflict
	}
	for _, c := range l.Components {
		component, ok := t.s.listings[t.k(c.ListingID)]
		if !ok || component.State != StateApproved || component.ArtifactDigest != c.ArtifactDigest {
			return ErrUnavailable
		}
	}
	t.s.listings[t.k(l.ID)] = l
	t.s.keys[t.k(key)] = l.ID
	return nil
}

func (t *memTx) listing(id string) (Listing, error) {
	l, ok := t.s.listings[t.k(id)]
	if !ok {
		return Listing{}, ErrNotFound
	}
	return l, nil
}

func (t *memTx) listingByKey(key string) (Listing, error) {
	id, ok := t.s.keys[t.k(key)]
	if !ok {
		return Listing{}, ErrNotFound
	}
	return t.listing(id)
}

func (t *memTx) listingsInState(state string) ([]Listing, error) {
	var out []Listing
	for k, l := range t.s.listings {
		if strings.HasPrefix(k, t.tenant+"/") && l.State == state {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *memTx) markApproved(id, signature, keyID string, at time.Time) (bool, error) {
	l, ok := t.s.listings[t.k(id)]
	if !ok || l.State != StatePending {
		return false, nil
	}
	l.State, l.Signature, l.SigningKeyID, l.ApprovedAt = StateApproved, &signature, &keyID, &at
	t.s.listings[t.k(id)] = l
	return true, nil
}

func (t *memTx) insertClone(c Clone, key, hash string) error {
	if _, dup := t.s.cloneKey[t.k(key)]; dup {
		return ErrConflict
	}
	t.s.clones[t.k(c.ID)] = c
	t.s.cloneKey[t.k(key)] = c.ID
	t.s.hashes[t.k(c.ID)] = hash
	return nil
}

func (t *memTx) cloneByKey(key string) (Clone, string, error) {
	id, ok := t.s.cloneKey[t.k(key)]
	if !ok {
		return Clone{}, "", ErrNotFound
	}
	return t.s.clones[t.k(id)], t.s.hashes[t.k(id)], nil
}

func (t *memTx) cloneByID(id string) (Clone, error) {
	c, ok := t.s.clones[t.k(id)]
	if !ok {
		return Clone{}, ErrNotFound
	}
	return c, nil
}

func (t *memTx) completeClone(id string, agentID types.AgentID, versionID types.AgentVersionID, at time.Time) (bool, error) {
	c, ok := t.s.clones[t.k(id)]
	if !ok || c.State != CloneStatePending {
		return false, nil
	}
	c.AgentID, c.AgentVersionID, c.State, c.CompletedAt = &agentID, &versionID, CloneStateCompleted, &at
	t.s.clones[t.k(id)] = c
	return true, nil
}

func (t *memTx) emit(_ context.Context, rec record) error {
	t.s.audits++
	t.s.events[t.tenant] = append(t.s.events[t.tenant], memEvent{eventType: rec.eventType, key: rec.actor.IdempotencyKey, hash: rec.data["request_sha256"]})
	return nil
}

// --- harness ---------------------------------------------------------------------------

type harness struct {
	t        *testing.T
	registry *fakeRegistry
	store    *memStore
	handler  http.Handler
	spans    *tracetest.SpanRecorder
	n        int
}

func sequentialIDs() func() string {
	var mu sync.Mutex
	n := 0
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		n++
		return fmt.Sprintf("01999999-0000-7000-8000-%012x", 0x100000+n)
	}
}

func newHarness(t *testing.T, keys map[string]string, enabled bool) *harness {
	t.Helper()
	ids := sequentialIDs()
	h := &harness{t: t, registry: newFakeRegistry(ids), store: newMemStore(), spans: tracetest.NewSpanRecorder()}
	var verifier Verifier
	if keys != nil {
		ring, err := NewKeyRing(keys)
		if err != nil {
			t.Fatal(err)
		}
		verifier = ring
	}
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(h.spans))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	svc := NewService(nil, h.registry, withStore(h.store), WithPack(func(context.Context) bool { return enabled }),
		WithVerifier(verifier), WithTracerProvider(provider),
		WithIDs(func() (string, error) { return ids(), nil }),
		WithClock(func() time.Time { return time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC) }))
	h.handler = NewHandler(svc)
	return h
}

func (h *harness) call(method, path, tenant, key string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	ctx, err := tenancy.WithTenant(req.Context(), tenant)
	if err != nil {
		h.t.Fatal(err)
	}
	if key == "" {
		h.n++
		key = "unit-" + strconv.Itoa(h.n)
	}
	ctx = WithActor(ctx, Actor{PrincipalID: unitActor, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: key, Environment: "local"})
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

func decodeInto[T any](t *testing.T, rec *httptest.ResponseRecorder, status int) T {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d body = %s", rec.Code, status, rec.Body.String())
	}
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var body map[string]string
	if rec.Code != status || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["code"] != code || body["message"] != message || len(body["request_id"]) != 36 {
		t.Fatalf("got %d %s, want %d %s %q", rec.Code, rec.Body.String(), status, code, message)
	}
}

// testSigner signs listing statements the way `cosign sign-blob --key` does
// (ECDSA P-256 over SHA-256, ASN.1 DER, standard base64).
type testSigner struct {
	key *ecdsa.PrivateKey
	pem string
}

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

func (s testSigner) sign(t *testing.T, statement string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(statement))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// --- tests -----------------------------------------------------------------------------

// TestCloneCopiesVersionPinNotLiveAlias: the clone's AgentVersion carries the listing's
// pinned artifact/config digests even after the source agent moved to a newer version.
func TestCloneCopiesVersionPinNotLiveAlias(t *testing.T) {
	var fx cloneFixture
	loadJSON(t, "clone-version-pin.json", &fx)
	h := newHarness(t, fx.TrustedKeys, true)
	source := h.registry.seed(unitTenant, fx.Agent)
	pinned := h.registry.seedVersion(unitTenant, source.ID, fx.PinnedVersion)

	listing := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": pinned.ID, "sbom": fx.SBOMBase64}), http.StatusCreated)
	if listing.State != StatePending || listing.ArtifactDigest != fx.PinnedVersion.ArtifactDigest {
		t.Fatalf("listing = %+v", listing)
	}
	// A pending listing is not an approved agent and cannot be cloned.
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", unitTenant, "", fx.Clone), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "listing is not approved")
	approved := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "", fx.Approve), http.StatusOK)
	if approved.State != StateApproved {
		t.Fatalf("approve = %+v", approved)
	}

	// The source agent's live latest version moves on after approval.
	live := h.registry.seedVersion(unitTenant, source.ID, fx.LiveVersion)
	if h.registry.latest(unitTenant, source.ID).ArtifactDigest != fx.Expect.NotArtifactDigest || live.ArtifactDigest == pinned.ArtifactDigest {
		t.Fatal("fixture live version did not move")
	}

	// An alias in place of the listing id, or a live-alias field in the body, never resolves.
	for _, alias := range []string{"latest", string(source.ID), "live"} {
		wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+alias+"/clone", unitTenant, "", fx.Clone), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	aliasBody := map[string]string{"name": fx.Clone["name"], "sponsor_principal_id": fx.Clone["sponsor_principal_id"], "agent_version": "latest"}
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", unitTenant, "", aliasBody), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")

	clone := decodeInto[Clone](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", unitTenant, "clone-pin", fx.Clone), http.StatusCreated)
	if clone.ArtifactDigest != fx.Expect.ArtifactDigest || clone.ConfigDigest != fx.Expect.ConfigDigest || clone.State != CloneStateCompleted || clone.AgentVersionID == nil || clone.AgentID == nil {
		t.Fatalf("clone = %+v", clone)
	}
	versions := h.registry.versionsOf(unitTenant, *clone.AgentID)
	if len(versions) != 1 || versions[0].ID != *clone.AgentVersionID {
		t.Fatalf("cloned agent versions = %+v", versions)
	}
	if versions[0].ArtifactDigest != fx.Expect.ArtifactDigest || versions[0].ArtifactDigest == fx.Expect.NotArtifactDigest || versions[0].ConfigDigest != fx.Expect.ConfigDigest {
		t.Fatalf("clone followed the live alias: %+v", versions[0])
	}
	copied, err := h.registry.Get(mustTenant(t, unitTenant), *clone.AgentID)
	if err != nil || copied.Name != fx.Clone["name"] || string(copied.SponsorPrincipalID) != fx.Clone["sponsor_principal_id"] ||
		copied.AttachmentMode != fx.Expect.AttachmentMode || copied.ControlMode != fx.Expect.ControlMode || copied.ObservationTraces != fx.Expect.ObservationTraces {
		t.Fatalf("cloned agent = %+v %v", copied, err)
	}
	// True replay returns the original clone; the same key with another body is a 409.
	replay := decodeInto[Clone](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", unitTenant, "clone-pin", fx.Clone), http.StatusCreated)
	if replay.ID != clone.ID || *replay.AgentVersionID != *clone.AgentVersionID {
		t.Fatalf("replay = %+v, want %+v", replay, clone)
	}
	other := map[string]string{"name": "someone-else", "sponsor_principal_id": fx.Clone["sponsor_principal_id"]}
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", unitTenant, "clone-pin", other), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	// Another tenant cannot see or clone the listing: byte-identical to a missing listing.
	foreign := h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", otherTenant, "", fx.Clone)
	missing := h.call(http.MethodPost, "/v1/marketplace/listings/01999999-0000-7000-8000-0000000fffff/clone", unitTenant, "", fx.Clone)
	wantError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if foreign.Body.String() != missing.Body.String() {
		t.Fatalf("foreign %s != missing %s", foreign.Body.String(), missing.Body.String())
	}
}

// TestCloneComposeDoesNotExecute is the DoD "no drive-by execute": every catalog
// operation runs with zero execute spans, zero outbound requests and no run started.
func TestCloneComposeDoesNotExecute(t *testing.T) {
	var fx driveByFixture
	loadJSON(t, "drive-by-execute.json", &fx)
	var clone cloneFixture
	loadJSON(t, "clone-version-pin.json", &clone)
	signer := newTestSigner(t)
	h := newHarness(t, map[string]string{"drive-by": signer.pem}, true)

	outbound := &countingTransport{}
	previous := http.DefaultTransport
	http.DefaultTransport = outbound
	t.Cleanup(func() { http.DefaultTransport = previous })
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outbound.gatewayHit()
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(gateway.Close)

	source := h.registry.seed(unitTenant, clone.Agent)
	version := h.registry.seedVersion(unitTenant, source.ID, clone.PinnedVersion)
	composite := h.registry.seedVersion(unitTenant, source.ID, versionFixture{ArtifactDigest: digestOf("composite artifact"), ConfigDigest: digestOf("composite config")})

	done := map[string]bool{}
	listing := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": version.ID, "sbom": clone.SBOMBase64}), http.StatusCreated)
	done["create_listing"] = true
	decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "", map[string]string{
		"signature": signer.sign(t, listing.SignedStatement), "signing_key_id": "drive-by"}), http.StatusOK)
	done["approve"] = true
	composed := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/compositions", unitTenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": composite.ID, "sbom": clone.SBOMBase64, "component_listing_ids": []string{listing.ID}}), http.StatusCreated)
	if composed.Kind != KindComposite || len(composed.Components) != 1 || composed.Components[0].ArtifactDigest != clone.PinnedVersion.ArtifactDigest {
		t.Fatalf("composition = %+v", composed)
	}
	decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+composed.ID+"/approve", unitTenant, "", map[string]string{
		"signature": signer.sign(t, composed.SignedStatement), "signing_key_id": "drive-by"}), http.StatusOK)
	done["compose"] = true
	catalog := decodeInto[struct{ Items []Listing }](t, h.call(http.MethodGet, "/v1/marketplace/listings", unitTenant, "", nil), http.StatusOK)
	if len(catalog.Items) != 2 {
		t.Fatalf("catalog = %+v", catalog)
	}
	done["list"] = true
	decodeInto[Listing](t, h.call(http.MethodGet, "/v1/marketplace/listings/"+composed.ID, unitTenant, "", nil), http.StatusOK)
	done["get"] = true
	for _, id := range []string{listing.ID, composed.ID} {
		decodeInto[Clone](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+id+"/clone", unitTenant, "", clone.Clone), http.StatusCreated)
	}
	done["clone"] = true
	for _, op := range fx.Operations {
		if !done[op] {
			t.Fatalf("operation %s not exercised", op)
		}
	}

	var marketplaceSpans, executeSpans int
	for _, span := range h.spans.Ended() {
		name := span.Name()
		if strings.HasPrefix(name, "marketplace.") {
			marketplaceSpans++
		}
		for _, bad := range fx.ForbiddenSpanSubstrings {
			if strings.Contains(strings.ToLower(name), bad) {
				executeSpans++
			}
		}
	}
	if marketplaceSpans < fx.Expect.MinMarketplaceSpans {
		t.Fatalf("recorded %d marketplace spans, want >= %d (recorder not wired)", marketplaceSpans, fx.Expect.MinMarketplaceSpans)
	}
	if executeSpans != fx.Expect.ExecuteSpans {
		t.Fatalf("execute spans = %d, want %d", executeSpans, fx.Expect.ExecuteSpans)
	}
	if got := outbound.total(); got != fx.Expect.OutboundHTTPRequests {
		t.Fatalf("outbound requests = %d, want %d", got, fx.Expect.OutboundHTTPRequests)
	}
	// The registry surface the marketplace consumes has no run/execute method, and only
	// catalog calls were made.
	registry := reflect.TypeOf((*Registry)(nil)).Elem()
	for i := 0; i < registry.NumMethod(); i++ {
		for _, bad := range fx.ForbiddenRegistryMethods {
			if strings.Contains(registry.Method(i).Name, bad) {
				t.Fatalf("Registry exposes %s", registry.Method(i).Name)
			}
		}
	}
	for _, call := range h.registry.calls {
		switch call {
		case "Get", "GetVersion", "Create", "CreateVersion":
		default:
			t.Fatalf("unexpected registry call %s", call)
		}
	}
	// Static guard: no production file of this package imports an execution path. The module's own packages are
	// named relative to the module path of go.mod, so the guard holds in the private repository and in an export.
	module := goModule(t)
	forbidden := append([]string(nil), fx.ForbiddenImports...)
	for _, rel := range fx.ForbiddenModulePackages {
		forbidden = append(forbidden, module+"/"+rel)
	}
	moduleImports := 0
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if strings.HasPrefix(path, module+"/") {
				moduleImports++
			}
			for _, bad := range forbidden {
				if path == bad || strings.HasPrefix(path, bad+"/") {
					t.Fatalf("%s imports %s", name, path)
				}
			}
		}
	}
	if moduleImports == 0 {
		t.Fatalf("no production file imports a package of module %s: the module path is wrong", module)
	}
}

// goModule is the module path the repository's go.mod declares: the private module, or the public one in an
// export. Tests compare import paths with it instead of a written module name.
func goModule(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			return f[1]
		}
	}
	t.Fatal("go.mod declares no module")
	return ""
}

// TestComposeRequiresApprovedPins: compositions reference approved listings only, and
// copy each component's pin.
func TestComposeRequiresApprovedPins(t *testing.T) {
	var clone cloneFixture
	loadJSON(t, "clone-version-pin.json", &clone)
	signer := newTestSigner(t)
	h := newHarness(t, map[string]string{"k": signer.pem}, true)
	source := h.registry.seed(unitTenant, clone.Agent)
	version := h.registry.seedVersion(unitTenant, source.ID, clone.PinnedVersion)
	other := h.registry.seedVersion(unitTenant, source.ID, clone.LiveVersion)
	pending := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": version.ID, "sbom": clone.SBOMBase64}), http.StatusCreated)
	body := func(ids ...string) map[string]any {
		return map[string]any{"agent_id": source.ID, "agent_version_id": other.ID, "sbom": clone.SBOMBase64, "component_listing_ids": ids}
	}
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/compositions", unitTenant, "", body(pending.ID)), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "listing is not approved")
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/compositions", unitTenant, "", body("01999999-0000-7000-8000-0000000fffff")), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	for _, bad := range []map[string]any{body(), body(pending.ID, pending.ID), body("latest"), {"agent_id": source.ID, "agent_version_id": other.ID}} {
		wantError(t, h.call(http.MethodPost, "/v1/marketplace/compositions", unitTenant, "", bad), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
	many := make([]string, MaxComponents+1)
	for i := range many {
		many[i] = fmt.Sprintf("01999999-0000-7000-8000-%012x", 0x900000+i)
	}
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/compositions", unitTenant, "", body(many...)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+pending.ID+"/approve", unitTenant, "", map[string]string{
		"signature": signer.sign(t, pending.SignedStatement), "signing_key_id": "k"}), http.StatusOK)
	composed := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/compositions", unitTenant, "", body(pending.ID)), http.StatusCreated)
	if composed.State != StatePending || composed.Components[0].ListingID != pending.ID || !strings.Contains(composed.SignedStatement, clone.PinnedVersion.ArtifactDigest) {
		t.Fatalf("composition = %+v", composed)
	}
	// A composition is itself unlisted until its own signature verifies.
	catalog := decodeInto[struct{ Items []Listing }](t, h.call(http.MethodGet, "/v1/marketplace/listings", unitTenant, "", nil), http.StatusOK)
	if len(catalog.Items) != 1 || catalog.Items[0].ID != pending.ID {
		t.Fatalf("catalog = %+v", catalog.Items)
	}
}

// TestMarketplacePackOffUnit: with agp.marketplace off every path is the same 404.
func TestMarketplacePackOffUnit(t *testing.T) {
	h := newHarness(t, nil, false)
	var first string
	for _, route := range [][2]string{{http.MethodGet, "/v1/marketplace/listings"}, {http.MethodPost, "/v1/marketplace/listings"}, {http.MethodGet, "/v1/marketplace/listings/01999999-0000-7000-8000-000000000001"},
		{http.MethodPost, "/v1/marketplace/listings/01999999-0000-7000-8000-000000000001/approve"}, {http.MethodPost, "/v1/marketplace/listings/01999999-0000-7000-8000-000000000001/clone"},
		{http.MethodPost, "/v1/marketplace/compositions"}, {http.MethodGet, "/v1/marketplace/unknown"}} {
		rec := h.call(route[0], route[1], unitTenant, "", "{}")
		wantError(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if first == "" {
			first = rec.Body.String()
		} else if rec.Body.String() != first {
			t.Fatalf("pack-off 404 differs: %s vs %s", rec.Body.String(), first)
		}
	}
	if len(h.registry.calls) != 0 {
		t.Fatalf("pack-off reached the registry: %v", h.registry.calls)
	}
}

// TestAuthorizationDeniesBeforeSideEffect: 401/403/400 paths never reach the registry.
func TestAuthorizationDeniesBeforeSideEffect(t *testing.T) {
	h := newHarness(t, nil, true)
	req := httptest.NewRequest(http.MethodGet, "/v1/marketplace/listings", nil)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	wantError(t, rec, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated")
	ctx, _ := tenancy.WithTenant(context.Background(), unitTenant)
	ctx = WithActor(ctx, Actor{PrincipalID: unitActor, Role: "reviewer", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: "k", Environment: "local"})
	rec = httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/marketplace/listings", strings.NewReader(`{}`)).WithContext(ctx))
	wantError(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	for _, body := range []string{``, `{`, `[]`, `{"agent_id":null,"agent_version_id":"01999999-0000-7000-8000-000000000001"}`, `{"agent_version_id":"01999999-0000-7000-8000-000000000001"}`,
		`{"agent_id":"01999999-0000-7000-8000-000000000001","agent_version_id":"01999999-0000-7000-8000-000000000002","extra":1}`,
		`{"agent_id":"01999999-0000-7000-8000-000000000001","agent_version_id":"01999999-0000-7000-8000-000000000002","sbom":"not-base64!"}`,
		`{"agent_id":"01999999-0000-7000-8000-000000000001","agent_version_id":"01999999-0000-7000-8000-000000000002"} {}`} {
		wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", body), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "bad key with spaces", `{}`), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	if len(h.registry.calls) != 0 {
		t.Fatalf("denied requests reached the registry: %v", h.registry.calls)
	}
}

// TestDiscoveredAgentCannotBeListed: an unmediated (discovered) agent never enters the catalog.
func TestDiscoveredAgentCannotBeListed(t *testing.T) {
	var clone cloneFixture
	loadJSON(t, "clone-version-pin.json", &clone)
	h := newHarness(t, nil, true)
	discovered := clone.Agent
	discovered.Origin, discovered.AttachmentMode = "discovered", "discovered"
	a := h.registry.seed(unitTenant, discovered)
	v := h.registry.seedVersion(unitTenant, a.ID, clone.PinnedVersion)
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", map[string]any{"agent_id": a.ID, "agent_version_id": v.ID}), 412,
		"ERROR_CODE_V1_FAILED_PRECONDITION", "discovered agents cannot be listed")
}

type countingTransport struct {
	mu       sync.Mutex
	requests int
	gateway  int
}

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.requests++
	c.mu.Unlock()
	return nil, errors.New("outbound request blocked by test")
}

func (c *countingTransport) gatewayHit() {
	c.mu.Lock()
	c.gateway++
	c.mu.Unlock()
}

func (c *countingTransport) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests + c.gateway
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("sha256:%x", sum)
}

func mustTenant(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}
