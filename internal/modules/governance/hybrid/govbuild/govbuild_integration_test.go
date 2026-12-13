//go:build integration

package govbuild

// Postgres 18.6 integration: the builder against the real migrations, forced RLS and the tenancy_app login.
// TestBuildParity seeds a tenant with every case the gateway's reads R1 to R8 tell apart, builds its snapshot, signs
// it with a key made for the test and verifies it as a plane would, then compares each gateway read (the real
// functions of toolgw, observe, riskcontext and sod, against the same database) with what the verified snapshot
// says. The derivations below (entitled, privileged, latest, listed, grants, risk, consequence) are the reads slice
// 2d computes from a snapshot; the differences spec names (D-5, D-6, D-7) are asserted as differences.
//
// Rows are seeded by the superuser with the guard triggers and foreign keys off for the transaction
// (session_replication_role = replica, as policy_version_integration_test.go does): the tables' CHECKs still apply,
// and no change request, draft or approval is needed for a row the reads only select.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/observe"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/govsnapshot"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin, app, bypass *sql.DB // bypass: a login that is not a superuser but has BYPASSRLS
	container          testcontainers.Container
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixture != nil {
		for _, db := range []*sql.DB{fixture.app, fixture.bypass, fixture.admin} {
			if db != nil {
				_ = db.Close()
			}
		}
		if fixture.container != nil {
			_ = fixture.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func postgresDSN(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/govbuild"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func startFixture() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	bypassPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "govbuild"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	fx := &pgFixture{container: container}
	if err != nil {
		return fx, err
	}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password)); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE govbuild TO tenancy_app",
		"CREATE ROLE govbuild_bypass LOGIN NOSUPERUSER BYPASSRLS IN ROLE tenancy_app PASSWORD " + pq.QuoteLiteral(bypassPassword)} {
		if _, err = fx.admin.ExecContext(ctx, stmt); err != nil {
			return fx, err
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword)); err != nil {
		return fx, err
	}
	if fx.bypass, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "govbuild_bypass", bypassPassword)); err != nil {
		return fx, err
	}
	if err = fx.bypass.PingContext(ctx); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

func newID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func bound(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// seed runs fn in one superuser transaction with the guard triggers and foreign keys off.
func seed(t *testing.T, db *sql.DB, fn func(exec func(query string, args ...any))) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	fn(func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(query, args...); err != nil {
			t.Fatalf("seed: %v: %s", err, query)
		}
	})
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// try builds tenant's snapshot with ctx bound to ctxTenant and the transaction opened with opts on db and bound to
// txTenant ("" leaves it unbound).
func try(t *testing.T, db *sql.DB, tenant, ctxTenant, txTenant string, opts *sql.TxOptions, at time.Time) (govsnapshot.Snapshot, string, error) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if txTenant != "" {
		if err = tenancy.BindTx(bound(t, txTenant), tx); err != nil {
			t.Fatal(err)
		}
	}
	return Build(bound(t, ctxTenant), tx, tenant, at)
}

var snapshotTx = &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}

func build(t *testing.T, db *sql.DB, tenant string, at time.Time) govsnapshot.Snapshot {
	t.Helper()
	snap, _, err := try(t, db, tenant, tenant, tenant, snapshotTx, at)
	if err != nil {
		t.Fatalf("build %s: %v", tenant, err)
	}
	return snap
}

// held is snap as a plane holds it: signed at sequence 1 with a key made for the test, then verified.
func held(t *testing.T, snap govsnapshot.Snapshot) govsnapshot.Snapshot {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := govsnapshot.NewSigner("gov-test", key)
	if err != nil {
		t.Fatal(err)
	}
	snap.Sequence = 1
	_, wire, err := signer.SignSnapshot(snap)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	v, err := govsnapshot.NewVerifier(snap.TenantID, map[string]*ecdsa.PublicKey{"gov-test": &key.PublicKey}, govsnapshot.Window{TTL: 30 * time.Second, Skew: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	out, err := v.Snapshot(wire)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return out
}

// world is one seeded tenant: two human principals, two live agents and a deleted one, three tools (repo.retired
// deleted), seven delegations, risk context, flags and two policy versions.
type world struct {
	tenant, label                                              string
	alice, bob, live1, live2, gone                             string
	root, expired, revoked, future, child, lateRoot, lateChild string
}

func seedWorld(t *testing.T, db *sql.DB, label string) world {
	t.Helper()
	w := world{tenant: newID(t), label: label, alice: newID(t), bob: newID(t), live1: newID(t), live2: newID(t), gone: newID(t),
		root: newID(t), expired: newID(t), revoked: newID(t), future: newID(t), child: newID(t), lateRoot: newID(t), lateChild: newID(t)}
	fetch, deploy, retired := newID(t), newID(t), newID(t)
	seed(t, db, func(exec func(string, ...any)) {
		for _, a := range []struct {
			id, sponsor, mode, control, traces string
			deleted                            bool
		}{
			{w.live1, w.alice, "hosted", "enforce", "required", false},
			{w.live2, w.bob, "attached", "observe", "optional", false},
			{w.gone, w.alice, "hosted", "enforce", "off", true},
		} {
			exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
				qualify_eligible, created_at, updated_at, deleted_at, idempotency_key)
				VALUES ($1, $2, $3, $4::agp_agent_mode, $4::agp_agent_mode, $5::agp_control_mode, $6::agp_observation_traces, $7, false, now(), now(),
				CASE WHEN $8::boolean THEN now() END, $3)`, a.id, w.tenant, label+" agent "+a.id, a.mode, a.control, a.traces, a.sponsor, a.deleted)
		}
		for _, tool := range []struct {
			id, name string
			deleted  bool
		}{{fetch, "repo.fetch_url", false}, {deploy, "ops.deploy", false}, {retired, "repo.retired", true}} {
			exec(`INSERT INTO tools (id, tenant_id, name, description, created_at, updated_at, deleted_at, idempotency_key)
				VALUES ($1, $2, $3, $4, now(), now(), CASE WHEN $5::boolean THEN now() END, $1::uuid::text)`, tool.id, w.tenant, tool.name, label+" "+tool.name, tool.deleted)
		}
		for _, v := range []struct {
			tool                                  string
			ordinal                               int
			schema, risk, rev, class, description string
			envs                                  []string
		}{
			{fetch, 1, `{"type": "object", "properties": {"url": {"type": "string"}}}`, "low", "reversible", "legacy", "", []string{"local", "hybrid-dp"}},
			{fetch, 2, `{"type": "object"}`, "low", "reversible", "held", label + " fetch v2", []string{"hybrid-dp"}},
			{fetch, 3, `{"type": "object", "required": ["url"]}`, "medium", "compensable", "held", label + " fetch v3", []string{"staging", "hybrid-dp"}},
			{deploy, 1, `{"type": "object"}`, "high", "irreversible", "declared", label + " deploy v1", []string{"prod-saas", "hybrid-dp"}},
			{retired, 1, `{"type": "object"}`, "low", "reversible", "legacy", "", []string{"hybrid-dp"}},
		} {
			exec(`INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at,
				idempotency_key, classification, classified_by, description)
				VALUES ($1, $2, $3, $4, $5::jsonb, $6::agp_tool_base_risk, $7::agp_tool_reversibility, $8, now(), $1::uuid::text, $9,
				CASE WHEN $9 <> 'legacy' THEN $10::uuid END, nullif($11, ''))`,
				newID(t), w.tenant, v.tool, v.ordinal, v.schema, v.risk, v.rev, pq.Array(v.envs), v.class, w.alice, v.description)
		}
		// fetch v3 is held and approved; fetch v2 is held without an approval (pending).
		exec(`INSERT INTO tool_version_classifications (tenant_id, tool_id, ordinal, base_risk, reversibility, change_request_id, approved_by, approved_at)
			VALUES ($1, $2, 3, 'medium', 'compensable', $3, $4, now())`, w.tenant, fetch, newID(t), w.bob)
		exec(`INSERT INTO tool_version_attributes (tenant_id, tool_id, ordinal, output_classification, reads_private_data, ingests_untrusted_content,
			external_egress, output_schema, revision, change_request_id, approved_by, approved_at)
			VALUES ($1, $2, 1, 'internal', false, true, false, '{"type": "object", "required": ["status"]}'::jsonb, 1, $3, $4, now())`,
			w.tenant, fetch, newID(t), w.bob)
		exec(`INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition, definition_sha256, created_at)
			VALUES ($1, $2, 1, 'deploy-server', 'deploy', '{"name": "deploy", "inputSchema": {"type": "object"}}'::jsonb, 'sha256:' || repeat('c', 64), now())`,
			w.tenant, deploy)
		exec(`INSERT INTO mcp_tool_quarantines (tenant_id, tool_id, ordinal, request_id, quarantined_at) VALUES ($1, $2, 1, $3, now())`,
			w.tenant, deploy, newID(t))
		for _, d := range []struct {
			id, grantor, grantee, parent, sponsor, state string
			caps, envs                                   []string
			notBefore, expiresAt, created                string
			depth                                        int
		}{
			{w.root, w.alice, w.live1, "", w.alice, "active", []string{"repo.fetch_url", "ops.deploy"}, []string{"hybrid-dp", "local"}, "-1 hour", "1 hour", "-1 hour", 1},
			{w.expired, w.alice, w.live1, "", w.alice, "active", []string{"repo.fetch_url"}, []string{"hybrid-dp"}, "-3 hours", "-1 hour", "-3 hours", 1},
			{w.revoked, w.alice, w.live1, "", w.alice, "revoked", []string{"repo.fetch_url"}, []string{"staging"}, "-1 hour", "1 hour", "-50 minutes", 1},
			{w.future, w.bob, w.live2, "", w.bob, "active", []string{"repo.fetch_url"}, []string{"hybrid-dp"}, "1 hour", "2 hours", "-40 minutes", 1},
			{w.child, w.live1, w.live2, w.root, w.bob, "active", []string{"repo.fetch_url"}, []string{"hybrid-dp"}, "-30 minutes", "30 minutes", "-30 minutes", 2},
			{w.lateRoot, w.alice, w.live1, "", w.alice, "active", []string{"ops.deploy"}, []string{"hybrid-dp"}, "-3 hours", "-2 hours", "-3 hours", 1},
			{w.lateChild, w.live1, w.live2, w.lateRoot, w.bob, "active", []string{"ops.deploy"}, []string{"hybrid-dp"}, "-20 minutes", "1 hour", "-20 minutes", 2},
		} {
			exec(`INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities, environments,
				not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, revoked_at, idempotency_key)
				VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, $6, $7, now() + $8::interval, now() + $9::interval, $10, $11, $12,
				now() + $13::interval, CASE WHEN $12 = 'revoked' THEN now() END, $1::uuid::text)`,
				d.id, w.tenant, d.grantor, d.grantee, d.parent, pq.Array(d.caps), pq.Array(d.envs), d.notBefore, d.expiresAt, d.depth,
				d.sponsor, d.state, d.created)
		}
		for agent, score := range map[string]int{w.live1: 70, w.gone: 90} {
			exec(`INSERT INTO agent_trust_scores (tenant_id, agent_id, trust_score, revision, updated_at, proposed_by, approved_by)
				VALUES ($1, $2, $3, 1, now(), $4, $5)`, w.tenant, agent, score, w.alice, w.bob)
		}
		for _, b := range []struct {
			name           string
			version, value int
		}{{"repo.fetch_url", 1, 2}, {"repo.retired", 1, 1}, {"repo.fetch_url", 9, 3}} {
			exec(`INSERT INTO tool_blast_radius (tenant_id, tool_name, tool_version, blast_radius, revision, updated_at, proposed_by, approved_by)
				VALUES ($1, $2, $3, $4, 1, now(), $5, $6)`, w.tenant, b.name, b.version, b.value, w.alice, w.bob)
		}
		for _, h := range []struct {
			name    string
			version int
			flag    bool
		}{{"repo.fetch_url", 1, false}, {"ops.deploy", 1, true}, {"repo.retired", 1, false}, {"repo.fetch_url", 9, false}} {
			exec(`INSERT INTO tool_high_consequence (tenant_id, tool_name, tool_version, high_consequence, revision, change_request_id, updated_at)
				VALUES ($1, $2, $3, $4, 1, $5, now())`, w.tenant, h.name, h.version, h.flag, newID(t))
		}
		for version := 1; version <= 2; version++ {
			exec(`INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest, signing_key_id,
				signature, change_request_id, draft_id, published_at, published_by, approved_by)
				VALUES ($1, $2, $3, 'sha256:' || repeat('a', 64), jsonb_build_object('label', $3::text, 'version', $2::int), 'sha256:' || repeat('d', 64),
				'sha256:' || repeat('e', 64), repeat('b', 64), encode(convert_to('placeholder-' || $2::int::text, 'UTF8'), 'base64'), $4, $5,
				now() - make_interval(hours => 3 - $2::int), $6, $7)`,
				w.tenant, version, strings.ReplaceAll(label, " ", "-"), newID(t), newID(t), w.alice, w.bob)
		}
	})
	return w
}

// Lookups in a verified snapshot.

func toolVersion(s govsnapshot.Snapshot, name string, ordinal int) (govsnapshot.ToolVersion, bool) {
	for _, v := range s.ToolVersions {
		if v.Name == name && v.Ordinal == ordinal {
			return v, true
		}
	}
	return govsnapshot.ToolVersion{}, false
}

func agentOf(s govsnapshot.Snapshot, id string) (govsnapshot.Agent, bool) {
	for _, a := range s.Agents {
		if a.ID == id {
			return a, true
		}
	}
	return govsnapshot.Agent{}, false
}

func rowTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(govsnapshot.RowTimeLayout, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// jsonEqual: a and b are the same JSON value; no bytes (a NULL column) is JSON null, as a verified snapshot reads it.
func jsonEqual(a, b []byte) bool {
	if len(a) == 0 {
		a = []byte("null")
	}
	if len(b) == 0 {
		b = []byte("null")
	}
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// The derivations of R2, R4, R6 and R7 from a snapshot (slice 2d's reads).

// entitled is R2's Entitled: some version of the live tool is allowed in env.
func entitled(s govsnapshot.Snapshot, name, env string) bool {
	return slices.ContainsFunc(s.ToolVersions, func(v govsnapshot.ToolVersion) bool {
		return v.Name == name && slices.Contains(v.Environments, env)
	})
}

// privileged is R2's Privileged: such a version reads high or irreversible, or is pending.
func privileged(s govsnapshot.Snapshot, name, env string) bool {
	return slices.ContainsFunc(s.ToolVersions, func(v govsnapshot.ToolVersion) bool {
		return v.Name == name && slices.Contains(v.Environments, env) && (v.BaseRisk == "high" || v.Reversibility == "irreversible" || v.Pending)
	})
}

// latest is R4's Latest: the highest ordinal of the tool allowed in env and not pending.
func latest(s govsnapshot.Snapshot, name, env string) (int, bool) {
	best := 0
	for _, v := range s.ToolVersions {
		if v.Name == name && slices.Contains(v.Environments, env) && !v.Pending && v.Ordinal > best {
			best = v.Ordinal
		}
	}
	return best, best > 0
}

// usable: an active delegation to agent naming capability in env whose window is open at now.
func usable(t *testing.T, d govsnapshot.Delegation, agent, capability, env string, now time.Time) bool {
	return d.Grantee == agent && d.State == "active" && !now.Before(rowTime(t, d.NotBefore)) && now.Before(rowTime(t, d.ExpiresAt)) &&
		slices.Contains(d.Capabilities, capability) && slices.Contains(d.Environments, env)
}

// listed is R4's List: each granted tool at its latest version in env, unless that version is quarantined, by name.
func listed(t *testing.T, s govsnapshot.Snapshot, agent, env string, now time.Time) []toolgw.MCPTool {
	var names []string
	for _, v := range s.ToolVersions {
		if !slices.Contains(names, v.Name) {
			names = append(names, v.Name)
		}
	}
	slices.Sort(names)
	var out []toolgw.MCPTool
	for _, name := range names {
		ordinal, ok := latest(s, name, env)
		v, _ := toolVersion(s, name, ordinal)
		granted := slices.ContainsFunc(s.Delegations, func(d govsnapshot.Delegation) bool { return usable(t, d, agent, name, env, now) })
		if ok && !v.Quarantined && granted && len(out) < toolgw.MaxMCPTools {
			out = append(out, toolgw.MCPTool{Name: name, Description: v.Description, ToolVersion: ordinal, InputSchema: v.JSONSchema})
		}
	}
	return out
}

// grants is R4's Grants: the first two usable direct grants by (created_at, id), each as its grantors root first; a
// grant with an ancestor the snapshot does not hold (expired by built_at) is left out (spec D-6).
func grants(t *testing.T, s govsnapshot.Snapshot, agent, capability, env string, now time.Time) [][]string {
	byID := map[string]govsnapshot.Delegation{}
	var direct []govsnapshot.Delegation
	for _, d := range s.Delegations {
		byID[d.ID] = d
		if usable(t, d, agent, capability, env, now) {
			direct = append(direct, d)
		}
	}
	slices.SortFunc(direct, func(a, b govsnapshot.Delegation) int {
		return strings.Compare(a.CreatedAt+a.ID, b.CreatedAt+b.ID)
	})
	var out [][]string
	for _, d := range direct[:min(2, len(direct))] {
		chain, whole := []string{d.Grantor}, true
		for parent := d.Parent; parent != ""; {
			p, ok := byID[parent]
			if !ok {
				whole = false
				break
			}
			chain, parent = append([]string{p.Grantor}, chain...), p.Parent
		}
		if whole {
			out = append(out, chain)
		}
	}
	return out
}

// risk is R6: the approved trust of the agent and blast radius of the tool version, each the worst case when absent.
func risk(s govsnapshot.Snapshot, agent, name string, version int) (blast, trust int) {
	blast, trust = riskcontext.WorstBlast, riskcontext.WorstTrust
	for _, r := range s.TrustScores {
		if agent != "" && r.AgentID == agent {
			trust = r.TrustScore
		}
	}
	for _, r := range s.BlastRadius {
		if r.ToolName == name && r.ToolVersion == version {
			blast = r.BlastRadius
		}
	}
	return blast, trust
}

// consequence is R7: the approved flag, true when absent.
func consequence(s govsnapshot.Snapshot, name string, version int) bool {
	for _, h := range s.HighConsequence {
		if h.ToolName == name && h.ToolVersion == version {
			return h.HighConsequence
		}
	}
	return true
}

func fromGateway(d delegation.Delegation) govsnapshot.Delegation {
	return govsnapshot.Delegation{ID: d.ID, Grantor: string(d.GrantorPrincipalID), Grantee: string(d.GranteePrincipalID), Parent: d.ParentID,
		Capabilities: d.Capabilities, Environments: d.Environments, NotBefore: govsnapshot.FormatRowTime(d.NotBefore),
		ExpiresAt: govsnapshot.FormatRowTime(d.ExpiresAt), ChainDepth: d.ChainDepth, Sponsor: string(d.SponsorPrincipalID), State: d.State,
		CreatedAt: govsnapshot.FormatRowTime(d.CreatedAt)}
}

var environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"}

// TestBuildParity: for one seeded tenant, every gateway read R1 to R8 answers as the verified snapshot says, but for
// the differences spec D-5 to D-7 name, which are asserted as such; each kind holds exactly the rows it should.
func TestBuildParity(t *testing.T) {
	fx := mustFixture(t)
	w := seedWorld(t, fx.admin, "tenant a")
	at := time.Now()
	s := held(t, build(t, fx.app, w.tenant, at))
	ctx := bound(t, w.tenant)
	now := time.Now()
	counts := map[string]int{"tool_versions": len(s.ToolVersions), "delegations": len(s.Delegations), "agents": len(s.Agents),
		"trust_scores": len(s.TrustScores), "blast_radius": len(s.BlastRadius), "high_consequence": len(s.HighConsequence)}
	if want := map[string]int{"tool_versions": 4, "delegations": 5, "agents": 2, "trust_scores": 1, "blast_radius": 1, "high_consequence": 2}; !reflect.DeepEqual(counts, want) {
		t.Errorf("rows per kind %v, want %v", counts, want)
	}

	// R1: every version the gateway finds is in with the same values, and every version it does not find is not.
	capabilities := toolgw.PostgresCapabilities{DB: fx.app}
	found := 0
	for _, k := range []struct {
		name    string
		ordinal int
	}{{"repo.fetch_url", 1}, {"repo.fetch_url", 2}, {"repo.fetch_url", 3}, {"repo.fetch_url", 9}, {"ops.deploy", 1}, {"repo.retired", 1}} {
		got, err := capabilities.Lookup(ctx, k.name, k.ordinal)
		v, ok := toolVersion(s, k.name, k.ordinal)
		if errors.Is(err, toolgw.ErrCapabilityNotFound) {
			if ok {
				t.Errorf("R1 %s@%d: the gateway finds no capability, the snapshot holds %+v", k.name, k.ordinal, v)
			}
			continue
		}
		if err != nil || !ok {
			t.Errorf("R1 %s@%d: gateway %v, in the snapshot %t", k.name, k.ordinal, err, ok)
			continue
		}
		found++
		snap := toolgw.Capability{Name: v.Name, ToolVersion: v.Ordinal, BaseRisk: v.BaseRisk, Reversibility: v.Reversibility,
			Environments: v.Environments, Output: toolgw.OutputAttributes{Approved: v.Output.Approved, Classification: got.Output.Classification,
				ReadsPrivateData: v.Output.ReadsPrivateData, IngestsUntrustedContent: v.Output.IngestsUntrustedContent, ExternalEgress: v.Output.ExternalEgress},
			Upstream:    toolgw.UpstreamTool{Server: v.Upstream.Server, Name: v.Upstream.Name, Digest: v.Upstream.DefinitionSHA256},
			Quarantined: v.Quarantined, Pending: v.Pending}
		gate := got
		gate.JSONSchema, gate.OutputSchema = nil, nil
		if !reflect.DeepEqual(gate, snap) || string(got.Output.Classification) != v.Output.Classification ||
			!jsonEqual(got.JSONSchema, v.JSONSchema) || !jsonEqual(got.OutputSchema, v.OutputSchema) {
			t.Errorf("R1 %s@%d: gateway %+v %s %s, snapshot %+v", k.name, k.ordinal, got, got.JSONSchema, got.OutputSchema, v)
		}
	}
	if found != 4 {
		t.Errorf("R1: the gateway found %d versions, want 4", found)
	}

	// R2: entitled and privileged, for every tool name and environment.
	for _, name := range []string{"repo.fetch_url", "ops.deploy", "repo.retired", "repo.none"} {
		for _, env := range environments {
			e, err1 := capabilities.Entitled(ctx, name, env)
			p, err2 := capabilities.Privileged(ctx, name, env)
			if err1 != nil || err2 != nil || e != entitled(s, name, env) || p != privileged(s, name, env) {
				t.Errorf("R2 %s in %s: gateway entitled %t privileged %t (%v %v), snapshot %t %t", name, env, e, p, err1, err2,
					entitled(s, name, env), privileged(s, name, env))
			}
		}
	}

	// R3: each pair's delegations are the gateway's without those expired by built_at (D-5); the sponsor is S3's.
	resolver := toolgw.PostgresDelegations{DB: fx.app}
	expired := 0
	for _, pair := range [][2]string{{w.alice, w.live1}, {w.bob, w.live2}, {w.live1, w.live2}, {w.alice, w.live2}} {
		rows, err := resolver.Delegations(ctx, pair[0], pair[1])
		if err != nil {
			t.Fatalf("R3: %v", err)
		}
		want := []govsnapshot.Delegation{}
		for _, d := range rows {
			if d.ExpiresAt.After(s.BuiltAt) {
				want = append(want, fromGateway(d))
			} else {
				expired++
			}
		}
		got := []govsnapshot.Delegation{}
		for _, d := range s.Delegations {
			if d.Grantor == pair[0] && d.Grantee == pair[1] {
				got = append(got, d)
			}
		}
		slices.SortFunc(got, func(a, b govsnapshot.Delegation) int { return strings.Compare(a.CreatedAt+a.ID, b.CreatedAt+b.ID) })
		if !reflect.DeepEqual(got, want) {
			t.Errorf("R3 %s to %s: snapshot %+v, want the gateway's unexpired %+v", pair[0], pair[1], got, want)
		}
	}
	if expired != 2 {
		t.Errorf("R3: %d of the gateway's delegations expired by built_at, want 2 (D-5)", expired)
	}
	for _, id := range []string{w.live1, w.live2, w.gone} {
		sponsor, ok, err := resolver.AgentSponsor(ctx, id)
		a, in := agentOf(s, id)
		if err != nil || ok != in || sponsor != a.Sponsor {
			t.Errorf("R3 sponsor of %s: gateway %q %t %v, snapshot %q %t", id, sponsor, ok, err, a.Sponsor, in)
		}
	}

	// R4: the MCP list, latest version and grants.
	mcp := toolgw.PostgresMCPTools{DB: fx.app}
	listedTools := 0
	for _, agent := range []string{w.live1, w.live2, w.gone} {
		for _, env := range []string{"hybrid-dp", "staging", "local"} {
			got, err := mcp.List(ctx, agent, env)
			want := listed(t, s, agent, env, now)
			same := err == nil && len(got) == len(want)
			for i := 0; same && i < len(got); i++ {
				same = got[i].Name == want[i].Name && got[i].Description == want[i].Description && got[i].ToolVersion == want[i].ToolVersion &&
					jsonEqual(got[i].InputSchema, want[i].InputSchema)
			}
			if !same {
				t.Errorf("R4 list for %s in %s: gateway %+v (%v), snapshot %+v", agent, env, got, err, want)
			}
			listedTools += len(got)
		}
	}
	if listedTools != 3 {
		t.Errorf("R4: the gateway listed %d tools, want 3 (repo.fetch_url@3 to both agents in hybrid-dp, @1 to live1 in local)", listedTools)
	}
	for _, name := range []string{"repo.fetch_url", "ops.deploy", "repo.retired"} {
		for _, env := range environments {
			ordinal, ok, err := mcp.Latest(ctx, name, env)
			wantOrdinal, wantOK := latest(s, name, env)
			if err != nil || ordinal != wantOrdinal || ok != wantOK {
				t.Errorf("R4 latest %s in %s: gateway %d %t (%v), snapshot %d %t", name, env, ordinal, ok, err, wantOrdinal, wantOK)
			}
		}
	}
	for _, agent := range []string{w.live1, w.live2} {
		for _, capability := range []string{"repo.fetch_url", "ops.deploy"} {
			got, err := mcp.Grants(ctx, agent, capability, "hybrid-dp")
			want := grants(t, s, agent, capability, "hybrid-dp", now)
			if agent == w.live2 && capability == "ops.deploy" {
				// D-6: lateChild's parent expired before built_at. The gateway joins it anyway; the snapshot holds no
				// parent, so the grant is left out (its chain fails the delegation gate either way).
				if err != nil || !reflect.DeepEqual(got, [][]string{{w.alice, w.live1}}) || len(want) != 0 {
					t.Errorf("R4 grants (D-6): gateway %v (%v), snapshot %v; want [[alice live1]] and none", got, err, want)
				}
				continue
			}
			if err != nil || !reflect.DeepEqual(got, want) || len(got) == 0 {
				t.Errorf("R4 grants of %s to %s: gateway %v (%v), snapshot %v", capability, agent, got, err, want)
			}
		}
	}

	// R5: the current policy version, with its own signature.
	row, ok, err := toolgw.PostgresPolicyVersions{DB: fx.app}.CurrentPolicyVersion(ctx)
	p := s.PolicyVersion
	if err != nil || !ok || p == nil || p.Version != 2 || row.TenantID != p.TenantID || row.Version != p.Version || row.TemplateID != p.TemplateID ||
		row.TemplateDigest != p.TemplateDigest || string(row.Overlay) != p.Overlay || row.OverlayDigest != p.OverlayDigest ||
		row.ContentDigest != p.ContentDigest || row.SigningKeyID != p.SigningKeyID || row.Signature != p.Signature ||
		govsnapshot.FormatRowTime(row.PublishedAt) != p.PublishedAt {
		t.Errorf("R5: gateway %+v %t (%v), snapshot %+v", row, ok, err, p)
	}

	// R6: trust and blast radius, every agent with every tool version.
	source := riskcontext.NewSource(fx.app)
	for _, agent := range []string{w.live1, w.live2, w.gone, ""} {
		for _, k := range []struct {
			name    string
			version int
		}{{"repo.fetch_url", 1}, {"repo.fetch_url", 2}, {"repo.fetch_url", 9}, {"repo.retired", 1}, {"ops.deploy", 1}} {
			blast, trust := source.Resolve(context.Background(), w.tenant, agent, k.name, k.version)
			wantBlast, wantTrust := risk(s, agent, k.name, k.version)
			if blast != wantBlast || trust != wantTrust {
				t.Errorf("R6 %q, %s@%d: gateway blast %d trust %d, snapshot %d %d", agent, k.name, k.version, blast, trust, wantBlast, wantTrust)
			}
		}
	}

	// R7: the flag; a flag of a tool or version that is not live is left out of and reads true (D-7).
	flags := sod.NewConsequenceSource(fx.app)
	for _, k := range []struct {
		name    string
		version int
	}{{"repo.fetch_url", 1}, {"ops.deploy", 1}, {"repo.fetch_url", 2}, {"repo.retired", 1}, {"repo.fetch_url", 9}} {
		got, want := flags.HighConsequence(context.Background(), w.tenant, k.name, k.version), consequence(s, k.name, k.version)
		if k.name == "repo.retired" || k.version == 9 {
			if got || !want {
				t.Errorf("R7 %s@%d (D-7): gateway %t, snapshot %t; want false and true", k.name, k.version, got, want)
			}
			continue
		}
		if got != want {
			t.Errorf("R7 %s@%d: gateway %t, snapshot %t", k.name, k.version, got, want)
		}
	}

	// R8: the observation settings of every agent.
	registry := observe.PostgresRegistry{DB: fx.app}
	for _, id := range []string{w.live1, w.live2, w.gone} {
		info, err := registry.AgentByID(ctx, id)
		a, ok := agentOf(s, id)
		if errors.Is(err, observe.ErrAgentNotFound) {
			if ok {
				t.Errorf("R8 %s: the gateway finds no agent, the snapshot holds %+v", id, a)
			}
			continue
		}
		if err != nil || !ok || info != (observe.AgentInfo{AttachmentMode: a.AttachmentMode, ControlMode: a.ControlMode, ObservationTraces: a.ObservationTraces}) {
			t.Errorf("R8 %s: gateway %+v (%v), snapshot %+v %t", id, info, err, a, ok)
		}
	}

	// A tenant with nothing: empty kinds, no policy version, as the gateway reads it.
	empty := newID(t)
	e := held(t, build(t, fx.app, empty, at))
	_, ok, err = toolgw.PostgresPolicyVersions{DB: fx.app}.CurrentPolicyVersion(bound(t, empty))
	if len(e.ToolVersions)+len(e.Delegations)+len(e.Agents)+len(e.TrustScores)+len(e.BlastRadius)+len(e.HighConsequence) != 0 ||
		e.PolicyVersion != nil || ok || err != nil {
		t.Errorf("an empty tenant: %+v; gateway policy version %t (%v)", e.Kinds, ok, err)
	}
}

// TestBuildTenancy: a tenant's snapshot holds its own rows and none of another tenant's, which has the same tool
// names; a transaction bound to another tenant, an unbound, writable or read-committed one, or one of a login that
// bypasses RLS is refused before any read.
func TestBuildTenancy(t *testing.T) {
	fx := mustFixture(t)
	a, b := seedWorld(t, fx.admin, "tenant a"), seedWorld(t, fx.admin, "tenant b")
	at := time.Now()
	wire := func(w world) []byte {
		raw, err := json.Marshal(build(t, fx.app, w.tenant, at))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	rawA, rawB := wire(a), wire(b)
	for _, c := range []struct {
		own, other world
		raw        []byte
	}{{a, b, rawA}, {b, a, rawB}} {
		for _, id := range []string{c.other.tenant, c.other.alice, c.other.live1, c.other.live2, c.other.root, c.other.child, c.other.label} {
			if bytes.Contains(c.raw, []byte(id)) {
				t.Errorf("the snapshot of %s holds %s of %s", c.own.label, id, c.other.label)
			}
		}
		for _, id := range []string{c.own.tenant, c.own.alice, c.own.live1, c.own.live2, c.own.root, c.own.child, c.own.label} {
			if !bytes.Contains(c.raw, []byte(id)) {
				t.Errorf("control: the snapshot of %s lacks its own %s", c.own.label, id)
			}
		}
	}
	for _, c := range []struct {
		name     string
		db       *sql.DB
		txTenant string
		opts     *sql.TxOptions
	}{
		{"bound to another tenant", fx.app, b.tenant, snapshotTx},
		{"unbound", fx.app, "", snapshotTx},
		{"writable", fx.app, a.tenant, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}},
		{"read committed", fx.app, a.tenant, &sql.TxOptions{ReadOnly: true}},
		{"a superuser login", fx.admin, a.tenant, snapshotTx},
		{"a login with BYPASSRLS", fx.bypass, a.tenant, snapshotTx},
	} {
		if _, _, err := try(t, c.db, a.tenant, a.tenant, c.txTenant, c.opts, at); !errors.Is(err, ErrBinding) {
			t.Errorf("%s: err = %v, want ErrBinding", c.name, err)
		}
	}
}

// TestQueriesNameTheTenant: each query names the tenant as well as RLS (the design, "Tenant binding"). Run alone
// under a login with BYPASSRLS, so the predicate is the only line, they read for tenant a exactly the kinds a's build
// reads under RLS, though tenant b has the same tool names and the newest policy version.
func TestQueriesNameTheTenant(t *testing.T) {
	fx := mustFixture(t)
	a, b := seedWorld(t, fx.admin, "tenant a"), seedWorld(t, fx.admin, "tenant b")
	seed(t, fx.admin, func(exec func(string, ...any)) {
		exec(`INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest, signing_key_id,
			signature, change_request_id, draft_id, published_at, published_by, approved_by)
			SELECT tenant_id, 3, template_id, template_digest, overlay, overlay_digest, content_digest, signing_key_id, signature, $2, $3,
			published_at, published_by, approved_by FROM policy_versions WHERE tenant_id = $1 AND version = 2`, b.tenant, newID(t), newID(t))
	})
	at := time.Now().UTC().Truncate(time.Second)
	_, want, err := try(t, fx.app, a.tenant, a.tenant, a.tenant, snapshotTx, at)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.bypass.BeginTx(context.Background(), snapshotTx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ctx := context.Background()
	var k govsnapshot.Kinds
	errs := make([]error, 7)
	k.ToolVersions, errs[0] = read(ctx, tx, "tool_versions", bounds.toolVersions, toolVersionsQuery, scanToolVersion, a.tenant)
	k.Delegations, errs[1] = read(ctx, tx, "delegations", bounds.delegations, delegationsQuery, scanDelegation, a.tenant, at)
	k.Agents, errs[2] = read(ctx, tx, "agents", bounds.agents, agentsQuery, scanAgent, a.tenant)
	k.TrustScores, errs[3] = read(ctx, tx, "trust_scores", bounds.agents, trustQuery, scanTrust, a.tenant)
	k.BlastRadius, errs[4] = read(ctx, tx, "blast_radius", bounds.toolVersions, blastQuery, scanBlast, a.tenant)
	k.HighConsequence, errs[5] = read(ctx, tx, "high_consequence", bounds.toolVersions, consequenceQuery, scanConsequence, a.tenant)
	k.PolicyVersion, errs[6] = readPolicyVersion(ctx, tx, a.tenant)
	_, got, err := assemble(a.tenant, at, k)
	if err = errors.Join(append(errs, err)...); err != nil || got != want {
		t.Errorf("tenant a's kinds read without RLS: content digest %q (%v), want its RLS build's %q", got, err, want)
	}
}

// TestBuildSizeBounds: a kind one row over its bound refuses the tenant's snapshot with a SizeError naming it; at
// the bound it builds. The bounds are lowered for the test.
func TestBuildSizeBounds(t *testing.T) {
	fx := mustFixture(t)
	tenant, tool, user := newID(t), newID(t), newID(t)
	seed(t, fx.admin, func(exec func(string, ...any)) {
		exec(`INSERT INTO tools (id, tenant_id, name, description, created_at, updated_at, idempotency_key)
			VALUES ($1, $2, 'repo.sized', 'sized', now(), now(), $1::uuid::text)`, tool, tenant)
		for i := 1; i <= 3; i++ {
			agent := newID(t)
			exec(`INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at,
				idempotency_key, classification) VALUES ($1, $2, $3, $4, '{"type": "object"}', 'low', 'reversible', '{hybrid-dp}', now(), $1::uuid::text, 'legacy')`,
				newID(t), tenant, tool, i)
			exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
				qualify_eligible, created_at, updated_at, idempotency_key)
				VALUES ($1, $2, $1::uuid::text, 'hosted', 'hosted', 'enforce', 'optional', $3, false, now(), now(), $1::uuid::text)`, agent, tenant, user)
			exec(`INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities, environments, not_before,
				expires_at, chain_depth, sponsor_principal_id, state, created_at, idempotency_key)
				VALUES ($1, $2, $3, $4, '{repo.sized}', '{hybrid-dp}', now(), now() + interval '1 hour', 1, $3, 'active', now(), $1::uuid::text)`,
				newID(t), tenant, user, agent)
		}
	})
	saved := bounds
	defer func() { bounds = saved }()
	for _, c := range []struct {
		kind  string
		bound *int
	}{{"tool_versions", &bounds.toolVersions}, {"delegations", &bounds.delegations}, {"agents", &bounds.agents}} {
		bounds = saved
		*c.bound = 2
		_, _, err := try(t, fx.app, tenant, tenant, tenant, snapshotTx, time.Now())
		var size *SizeError
		if !errors.As(err, &size) || size.Kind != c.kind || size.Max != 2 || !errors.Is(err, govsnapshot.ErrSize) {
			t.Errorf("%s over a bound of 2: err = %v, want a SizeError of %s", c.kind, err, c.kind)
		}
		*c.bound = 3
		if _, _, err = try(t, fx.app, tenant, tenant, tenant, snapshotTx, time.Now()); err != nil {
			t.Errorf("%s at a bound of 3: %v", c.kind, err)
		}
	}
}
