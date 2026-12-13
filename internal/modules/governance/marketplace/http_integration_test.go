//go:build integration

package marketplace

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin *sql.DB
	app   *sql.DB
}

var (
	pgOnce sync.Once
	pg     *pgFixture
	pgErr  error
	pgStop func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	if pgStop != nil {
		pgStop()
	}
	os.Exit(code)
}

// flakyRegistry is the real agent registry with an injectable CreateVersion failure.
type flakyRegistry struct {
	*agent.Service
	failVersions atomic.Int32
}

func (f *flakyRegistry) CreateVersion(ctx context.Context, id types.AgentID, in agent.VersionInput) (agent.AgentVersion, error) {
	if f.failVersions.Add(-1) >= 0 {
		return agent.AgentVersion{}, agent.ErrUnavailable
	}
	return f.Service.CreateVersion(ctx, id, in)
}

type integration struct {
	*harness
	fx       *pgFixture
	agents   *agent.Service
	registry *flakyRegistry
	svc      *Service
}

func newIntegration(t *testing.T, keys map[string]string, marketplaceOn, coreOn bool) *integration {
	t.Helper()
	fx := mustPG(t)
	agents := agent.NewService(fx.app, agent.WithPack(func(context.Context) bool { return coreOn }))
	registry := &flakyRegistry{Service: agents}
	var verifier Verifier
	if keys != nil {
		ring, err := NewKeyRing(keys)
		if err != nil {
			t.Fatal(err)
		}
		verifier = ring
	}
	svc := NewService(fx.app, registry, WithPack(func(context.Context) bool { return marketplaceOn }), WithVerifier(verifier))
	return &integration{harness: &harness{t: t, handler: NewHandler(svc)}, fx: fx, agents: agents, registry: registry, svc: svc}
}

func (in *integration) agentCtx(tenant, key string) context.Context {
	ctx := mustTenant(in.t, tenant)
	return agent.WithActor(ctx, agent.Actor{PrincipalID: unitActor, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: key, Environment: "local"})
}

func (in *integration) seed(tenant string, a agentFixture, versions ...versionFixture) (agent.Agent, []agent.AgentVersion) {
	in.t.Helper()
	suffix := randomHex(in.t, 6)
	created, err := in.agents.Create(in.agentCtx(tenant, "seed-agent-"+suffix), agent.AgentInput{Name: a.Name, Origin: a.Origin, AttachmentMode: a.AttachmentMode,
		ControlMode: a.ControlMode, ObservationTraces: a.ObservationTraces, SponsorPrincipalID: types.PrincipalID(a.SponsorPrincipalID)})
	if err != nil {
		in.t.Fatal(err)
	}
	var out []agent.AgentVersion
	for i, v := range versions {
		version, err := in.agents.CreateVersion(in.agentCtx(tenant, "seed-version-"+suffix+"-"+string(rune('a'+i))), created.ID, agent.VersionInput{ArtifactDigest: v.ArtifactDigest, ConfigDigest: v.ConfigDigest})
		if err != nil {
			in.t.Fatal(err)
		}
		out = append(out, version)
	}
	return created, out
}

func (in *integration) addVersion(tenant string, id types.AgentID, v versionFixture) agent.AgentVersion {
	in.t.Helper()
	version, err := in.agents.CreateVersion(in.agentCtx(tenant, "live-"+randomHex(in.t, 6)), id, agent.VersionInput{ArtifactDigest: v.ArtifactDigest, ConfigDigest: v.ConfigDigest})
	if err != nil {
		in.t.Fatal(err)
	}
	return version
}

func freshTenant(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestCloneCopiesVersionPinNotLiveAliasIntegration runs the clone-version-pin fixture
// against Postgres and the real agent registry, with the fixture's cosign v3.1.3 signature.
func TestCloneCopiesVersionPinNotLiveAliasIntegration(t *testing.T) {
	var fx cloneFixture
	loadJSON(t, "clone-version-pin.json", &fx)
	in := newIntegration(t, fx.TrustedKeys, true, true)
	tenant, other := freshTenant(t), freshTenant(t)
	source, versions := in.seed(tenant, fx.Agent, fx.PinnedVersion)
	pinned := versions[0]

	listing := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings", tenant, "list-pin", map[string]any{
		"agent_id": source.ID, "agent_version_id": pinned.ID, "sbom": fx.SBOMBase64}), http.StatusCreated)
	assertAtomic(t, in.fx.app, tenant, "marketplace_listings", listing.ID, "agp.marketplace.listing.create", "list-pin")
	wantError(t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "", fx.Clone), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "listing is not approved")
	decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", tenant, "approve-pin", fx.Approve), http.StatusOK)
	assertAtomic(t, in.fx.app, tenant, "marketplace_listings", listing.ID, "agp.marketplace.listing.approve", "approve-pin")

	// The source agent's live latest version moves on after approval.
	live := in.addVersion(tenant, source.ID, fx.LiveVersion)
	all, err := in.agents.ListVersions(in.agentCtx(tenant, "read"), source.ID)
	if err != nil || all[len(all)-1].ID != live.ID || live.ArtifactDigest != fx.Expect.NotArtifactDigest {
		t.Fatalf("live version did not move: %+v %v", all, err)
	}

	// Phase-2 failure then resume with the same key: exactly one agent and one version.
	in.registry.failVersions.Store(1)
	wantError(t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "clone-pin", fx.Clone), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	clone := decodeInto[Clone](t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "clone-pin", fx.Clone), http.StatusCreated)
	if clone.State != CloneStateCompleted || clone.ArtifactDigest != fx.Expect.ArtifactDigest || clone.ConfigDigest != fx.Expect.ConfigDigest || clone.AgentID == nil || clone.AgentVersionID == nil {
		t.Fatalf("clone = %+v", clone)
	}
	assertAtomic(t, in.fx.app, tenant, "marketplace_clones", clone.ID, "agp.marketplace.listing.clone", "clone-pin")
	cloned, err := in.agents.ListVersions(in.agentCtx(tenant, "read"), *clone.AgentID)
	if err != nil || len(cloned) != 1 || cloned[0].ID != *clone.AgentVersionID {
		t.Fatalf("cloned versions = %+v %v", cloned, err)
	}
	if cloned[0].ArtifactDigest != fx.Expect.ArtifactDigest || cloned[0].ArtifactDigest == fx.Expect.NotArtifactDigest || cloned[0].ConfigDigest != fx.Expect.ConfigDigest {
		t.Fatalf("clone followed the live alias: %+v", cloned[0])
	}
	copied, err := in.agents.Get(in.agentCtx(tenant, "read"), *clone.AgentID)
	if err != nil || copied.Name != fx.Clone["name"] || copied.AttachmentMode != fx.Expect.AttachmentMode || copied.ControlMode != fx.Expect.ControlMode {
		t.Fatalf("cloned agent = %+v %v", copied, err)
	}
	var named int
	if err = in.fx.admin.QueryRow("SELECT count(*) FROM agents WHERE tenant_id = $1 AND name = $2", tenant, fx.Clone["name"]).Scan(&named); err != nil || named != 1 {
		t.Fatalf("resumed clone created %d agents (%v)", named, err)
	}

	// Replay returns the original; the key with another body is 409.
	replay := decodeInto[Clone](t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "clone-pin", fx.Clone), http.StatusCreated)
	if replay.ID != clone.ID || *replay.AgentVersionID != *clone.AgentVersionID {
		t.Fatalf("replay = %+v", replay)
	}
	wantError(t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "clone-pin", map[string]string{"name": "other", "sponsor_principal_id": fx.Clone["sponsor_principal_id"]}),
		409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	wantError(t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "list-pin", fx.Clone), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")

	// Cross-tenant clone/read/approve: byte-identical to a missing listing.
	missingID := "01999999-0000-7000-8000-0000000fffff"
	for _, route := range [][2]string{{http.MethodGet, ""}, {http.MethodPost, "/clone"}, {http.MethodPost, "/approve"}} {
		var body any
		if route[0] == http.MethodPost {
			body = fx.Clone
			if route[1] == "/approve" {
				body = fx.Approve
			}
		}
		foreign := in.call(route[0], "/v1/marketplace/listings/"+listing.ID+route[1], other, "x-"+route[1], body)
		missing := in.call(route[0], "/v1/marketplace/listings/"+missingID+route[1], other, "y-"+route[1], body)
		wantError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if foreign.Body.String() != missing.Body.String() || strings.Contains(foreign.Body.String(), tenant) {
			t.Fatalf("foreign %s != missing %s", foreign.Body.String(), missing.Body.String())
		}
	}

	// The database refuses a clone that does not carry the listing pin, and completing a
	// clone with the live version.
	err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO marketplace_clones (id, tenant_id, listing_id, name, sponsor_principal_id, artifact_digest, config_digest, state, created_at, request_sha256, idempotency_key)
			VALUES ($1, $2, $3, 'x', $4, $5, $6, 'pending', now(), repeat('a', 64), 'db-guard')`, mustID(t), tenant, listing.ID, unitActor, fx.LiveVersion.ArtifactDigest, fx.LiveVersion.ConfigDigest)
		return err
	})
	assertPQ(t, err, "23514")
	err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		id := mustID(t)
		if _, err := tx.Exec(`INSERT INTO marketplace_clones (id, tenant_id, listing_id, name, sponsor_principal_id, artifact_digest, config_digest, state, created_at, request_sha256, idempotency_key)
			VALUES ($1, $2, $3, 'x', $4, $5, $6, 'pending', now(), repeat('a', 64), 'db-guard-2')`, id, tenant, listing.ID, unitActor, fx.PinnedVersion.ArtifactDigest, fx.PinnedVersion.ConfigDigest); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE marketplace_clones SET agent_id = $2, agent_version_id = $3, state = 'completed', completed_at = now() WHERE id = $1`, id, source.ID, live.ID)
		return err
	})
	assertPQ(t, err, "23514")

	// No drive-by execute: nothing ran.
	var runs int
	if err = in.fx.admin.QueryRow("SELECT count(*) FROM agent_runs WHERE tenant_id = $1", tenant).Scan(&runs); err != nil || runs != 0 {
		t.Fatalf("agent_runs = %d (%v)", runs, err)
	}
}

// TestMarketplacePackOffReturns404: with agp.marketplace off every route is absent (the
// same 404 as an unknown path) and nothing is written; with agp.core off the registry
// hides the agent, so listing it is also 404.
func TestMarketplacePackOffReturns404(t *testing.T) {
	var fx cloneFixture
	loadJSON(t, "clone-version-pin.json", &fx)
	on := newIntegration(t, fx.TrustedKeys, true, true)
	tenant := freshTenant(t)
	source, versions := on.seed(tenant, fx.Agent, fx.PinnedVersion)
	listing := decodeInto[Listing](t, on.call(http.MethodPost, "/v1/marketplace/listings", tenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": versions[0].ID, "sbom": fx.SBOMBase64}), http.StatusCreated)
	decodeInto[Listing](t, on.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", tenant, "", fx.Approve), http.StatusOK)
	var before int
	if err := on.fx.admin.QueryRow("SELECT (SELECT count(*) FROM marketplace_listings) + (SELECT count(*) FROM marketplace_clones)").Scan(&before); err != nil {
		t.Fatal(err)
	}

	off := newIntegration(t, fx.TrustedKeys, false, true)
	reference := off.call(http.MethodGet, "/v1/marketplace/does-not-exist", tenant, "k", nil)
	wantError(t, reference, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	for _, route := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/v1/marketplace/listings", nil},
		{http.MethodPost, "/v1/marketplace/listings", map[string]any{"agent_id": source.ID, "agent_version_id": versions[0].ID}},
		{http.MethodGet, "/v1/marketplace/listings/" + listing.ID, nil},
		{http.MethodPost, "/v1/marketplace/listings/" + listing.ID + "/approve", fx.Approve},
		{http.MethodPost, "/v1/marketplace/listings/" + listing.ID + "/clone", fx.Clone},
		{http.MethodPost, "/v1/marketplace/compositions", map[string]any{"agent_id": source.ID, "agent_version_id": versions[0].ID, "component_listing_ids": []string{listing.ID}}},
	} {
		rec := off.call(route.method, route.path, tenant, "k", route.body)
		wantError(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if rec.Body.String() != reference.Body.String() {
			t.Fatalf("%s %s pack-off body %s differs from an absent route %s", route.method, route.path, rec.Body.String(), reference.Body.String())
		}
	}
	var after int
	if err := on.fx.admin.QueryRow("SELECT (SELECT count(*) FROM marketplace_listings) + (SELECT count(*) FROM marketplace_clones)").Scan(&after); err != nil || after != before {
		t.Fatalf("pack-off wrote rows: %d -> %d (%v)", before, after, err)
	}
	// Retained data survives the pack being off: turning it back on still lists it.
	catalog := decodeInto[struct{ Items []Listing }](t, on.call(http.MethodGet, "/v1/marketplace/listings", tenant, "", nil), http.StatusOK)
	if len(catalog.Items) != 1 {
		t.Fatalf("retained catalog = %+v", catalog.Items)
	}
	coreOff := newIntegration(t, fx.TrustedKeys, true, false)
	wantError(t, coreOff.call(http.MethodPost, "/v1/marketplace/listings", tenant, "core-off-list", map[string]any{"agent_id": source.ID, "agent_version_id": versions[0].ID}), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, coreOff.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/clone", tenant, "core-off-clone", fx.Clone), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

// TestUnsignedAgentCannotListAsApprovedIntegration runs the unsigned-agent fixture against
// Postgres, and proves the schema itself refuses an unsigned approved row.
func TestUnsignedAgentCannotListAsApprovedIntegration(t *testing.T) {
	var fx unsignedFixture
	loadJSON(t, "unsigned-agent.json", &fx)
	in := newIntegration(t, fx.TrustedKeys, true, true)
	tenant := freshTenant(t)
	source, versions := in.seed(tenant, fx.Agent, fx.Version)
	submit := func(withSBOM bool) Listing {
		body := map[string]any{"agent_id": source.ID, "agent_version_id": versions[0].ID}
		if withSBOM {
			body["sbom"] = fx.SBOMBase64
		}
		return decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings", tenant, "", body), http.StatusCreated)
	}
	for _, c := range fx.Cases {
		listing := submit(c.WithSBOM)
		wantError(t, in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", tenant, "", c.Approve), c.Status, c.Code, c.Message)
		var state string
		if err := in.fx.admin.QueryRow("SELECT state::text FROM marketplace_listings WHERE id = $1", listing.ID).Scan(&state); err != nil || state != StatePending {
			t.Fatalf("%s: state = %s (%v)", c.Name, state, err)
		}
	}
	catalog := decodeInto[struct{ Items []Listing }](t, in.call(http.MethodGet, "/v1/marketplace/listings", tenant, "", nil), http.StatusOK)
	if len(catalog.Items) != 0 {
		t.Fatalf("unapproved listings listed: %+v", catalog.Items)
	}
	// every failed approval left a pending listing, which the pending list returns in
	// submission order and no other tenant sees.
	waiting := decodeInto[struct{ Items []Listing }](t, in.call(http.MethodGet, "/v1/marketplace/listings?state=pending", tenant, "", nil), http.StatusOK)
	if len(waiting.Items) != len(fx.Cases) {
		t.Fatalf("pending listings = %d, want %d", len(waiting.Items), len(fx.Cases))
	}
	for i, l := range waiting.Items {
		if l.State != StatePending || (i > 0 && l.CreatedAt.Before(waiting.Items[i-1].CreatedAt)) {
			t.Fatalf("pending list not in submission order: %+v", waiting.Items)
		}
	}
	other := decodeInto[struct{ Items []Listing }](t, in.call(http.MethodGet, "/v1/marketplace/listings?state=pending", freshTenant(t), "", nil), http.StatusOK)
	if len(other.Items) != 0 {
		t.Fatalf("another tenant sees pending listings: %+v", other.Items)
	}
	unsigned := submit(true)
	err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE marketplace_listings SET state = 'approved', approved_at = now() WHERE id = $1", unsigned.ID)
		return err
	})
	assertPQ(t, err, "23514")
	// A pinned digest cannot be rewritten, even by the application role.
	err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE marketplace_listings SET artifact_digest = $2 WHERE id = $1", unsigned.ID, digestOf("other"))
		return err
	})
	assertPQ(t, err, "42501")
	approved := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings/"+unsigned.ID+"/approve", tenant, "", fx.ApprovedCase.Approve), http.StatusOK)
	if approved.State != StateApproved {
		t.Fatalf("approved = %+v", approved)
	}
	err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE marketplace_listings SET state = 'pending', signature = NULL, signing_key_id = NULL, approved_at = NULL WHERE id = $1", unsigned.ID)
		return err
	})
	assertPQ(t, err, "40001")
	for _, table := range []string{"marketplace_listings", "marketplace_listing_components", "marketplace_clones"} {
		var enabled, forced bool
		if err := in.fx.admin.QueryRow("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1", table).Scan(&enabled, &forced); err != nil || !enabled || !forced {
			t.Fatalf("%s RLS enabled=%t forced=%t (%v)", table, enabled, forced, err)
		}
	}
}

// TestApproveRaceSingleWinner: two approvals of one listing under different keys; the
// compare-and-set lets exactly one win and the other is 412, deterministically.
func TestApproveRaceSingleWinner(t *testing.T) {
	var fx unsignedFixture
	loadJSON(t, "unsigned-agent.json", &fx)
	in := newIntegration(t, fx.TrustedKeys, true, true)
	tenant := freshTenant(t)
	source, versions := in.seed(tenant, fx.Agent, fx.Version)
	listing := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings", tenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": versions[0].ID, "sbom": fx.SBOMBase64}), http.StatusCreated)
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	in.svc.beforeApproveCAS = func() {
		first := false
		once.Do(func() { first = true })
		if first {
			close(reached)
			<-release
		}
	}
	slow := make(chan int, 1)
	go func() {
		rec := in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", tenant, "race-slow", fx.ApprovedCase.Approve)
		slow <- rec.Code
	}()
	<-reached
	fast := in.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", tenant, "race-fast", fx.ApprovedCase.Approve)
	if fast.Code != http.StatusOK {
		t.Fatalf("fast approve = %d %s", fast.Code, fast.Body.String())
	}
	close(release)
	if code := <-slow; code != http.StatusPreconditionFailed {
		t.Fatalf("slow approve = %d, want 412", code)
	}
	var events int
	if err := in.fx.admin.QueryRow("SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2", tenant, eventApproved).Scan(&events); err != nil || events != 1 {
		t.Fatalf("approved events = %d (%v)", events, err)
	}
}

// TestComposeFromApprovedPinsIntegration: compositions copy approved component pins; the
// database refuses a pending component.
func TestComposeFromApprovedPinsIntegration(t *testing.T) {
	var fx cloneFixture
	loadJSON(t, "clone-version-pin.json", &fx)
	signer := newTestSigner(t)
	keys := map[string]string{"compose": signer.pem}
	for id, pem := range fx.TrustedKeys {
		keys[id] = pem
	}
	in := newIntegration(t, keys, true, true)
	tenant := freshTenant(t)
	source, versions := in.seed(tenant, fx.Agent, fx.PinnedVersion, fx.LiveVersion)
	component := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings", tenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": versions[0].ID, "sbom": fx.SBOMBase64}), http.StatusCreated)
	body := map[string]any{"agent_id": source.ID, "agent_version_id": versions[1].ID, "sbom": fx.SBOMBase64, "component_listing_ids": []string{component.ID}}
	wantError(t, in.call(http.MethodPost, "/v1/marketplace/compositions", tenant, "", body), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "listing is not approved")
	err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO marketplace_listing_components (tenant_id, listing_id, position, component_listing_id, artifact_digest) VALUES ($1, $2, 1, $2, $3)",
			tenant, component.ID, component.ArtifactDigest)
		return err
	})
	if err == nil {
		t.Fatal("database accepted a self/pending component")
	}
	decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings/"+component.ID+"/approve", tenant, "", fx.Approve), http.StatusOK)
	composed := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/compositions", tenant, "compose-1", body), http.StatusCreated)
	assertAtomic(t, in.fx.app, tenant, "marketplace_listings", composed.ID, "agp.marketplace.listing.compose", "compose-1")
	if composed.Kind != KindComposite || len(composed.Components) != 1 || composed.Components[0].ArtifactDigest != fx.PinnedVersion.ArtifactDigest {
		t.Fatalf("composed = %+v", composed)
	}
	approved := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/listings/"+composed.ID+"/approve", tenant, "", map[string]string{
		"signature": signer.sign(t, composed.SignedStatement), "signing_key_id": "compose"}), http.StatusOK)
	got := decodeInto[Listing](t, in.call(http.MethodGet, "/v1/marketplace/listings/"+composed.ID, tenant, "", nil), http.StatusOK)
	if approved.State != StateApproved || got.SignedStatement != composed.SignedStatement || len(got.Components) != 1 {
		t.Fatalf("approved composite = %+v / %+v", approved, got)
	}
	replay := decodeInto[Listing](t, in.call(http.MethodPost, "/v1/marketplace/compositions", tenant, "compose-1", body), http.StatusCreated)
	if replay.ID != composed.ID {
		t.Fatalf("compose replay = %s, want %s", replay.ID, composed.ID)
	}
	body["component_listing_ids"] = []string{component.ID, composed.ID}
	wantError(t, in.call(http.MethodPost, "/v1/marketplace/compositions", tenant, "compose-1", body), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
}

// --- helpers ---------------------------------------------------------------------------

func assertAtomic(t *testing.T, db *sql.DB, tenant, table, id, action, key string) {
	t.Helper()
	err := inTenantTx(t, db, tenant, func(tx *sql.Tx) error {
		var rowXmin, auditXmin, outboxXmin, payload string
		err := tx.QueryRow(`SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text FROM `+table+` r
			JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
			JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2 AND a.xmin = o.xmin
			WHERE r.id = $1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload)
		if err != nil {
			return err
		}
		if rowXmin != auditXmin || rowXmin != outboxXmin {
			return errors.New("row, audit and outbox committed in different transactions")
		}
		if strings.Contains(payload, unitActor) || strings.Contains(payload, tenant) || !strings.Contains(payload, "envelope_sha256") {
			return errors.New("audit payload not redacted or not bound to its envelope: " + payload)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s atomicity: %v", action, err)
	}
}

func inTenantTx(t *testing.T, db *sql.DB, tenant string, fn func(*sql.Tx) error) error {
	t.Helper()
	ctx := mustTenant(t, tenant)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	return fn(tx)
}

func assertPQ(t *testing.T, err error, code string) {
	t.Helper()
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || string(pqErr.Code) != code {
		t.Fatalf("err = %v, want SQLSTATE %s", err, code)
	}
}

func mustID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func mustPG(t *testing.T) *pgFixture {
	t.Helper()
	pgOnce.Do(func() { pg, pgErr = startPG(t) })
	if pgErr != nil {
		t.Fatal(pgErr)
	}
	return pg
}

// startPG builds the schema with the real embedded per-module runner, exactly as the
// migration Job would, then connects as the non-superuser, non-BYPASSRLS application
// role. The container name is unique because other agents share the Docker daemon, and
// it is removed by that exact handle.
func startPG(t *testing.T) (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, suffix := randomHex(t, 18), randomHex(t, 18), randomHex(t, 4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p6-marketplace-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "marketplace"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		pgStop = func() { _ = container.Terminate(context.Background()) }
	}
	if err != nil {
		return nil, err
	}
	host, err := container.Host(ctx)
	if err != nil {
		return nil, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return nil, err
	}
	fx := &pgFixture{}
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "marketplace")); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return nil, err
	}
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		if v.Module == "governance" && v.Version < 3 {
			return nil, errors.New("governance migrations did not reach 0003_marketplace")
		}
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE marketplace TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			return nil, err
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "marketplace")); err != nil {
		return nil, err
	}
	return fx, fx.app.PingContext(ctx)
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}
