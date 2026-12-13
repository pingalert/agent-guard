package tenancy_test

// Recovery legal-hold unit and restore-drill harness for.
//
// TestRecoveryLegalHoldBlocksOffboard always runs the pure legal-hold units against the
// real tenancy.NextState / TenantLifecycle contract from. When
// scripts/dr/restore_staging.sh runs it with RECOVERY_DRILL_PHASE=verify-promoted it also
// drives the real Lifecycle.Offboard against the *restored* database.
//
// TestRecoveryDrillPhase is skipped unless restore_staging.sh sets RECOVERY_DRILL_PHASE.
// It seeds the source database/object store through the real P0 code (tenancy.Lifecycle,
// entitlement.Store, audit.AuditWriter via metering.Journal, events.OutboxWriter,
// object.Store) and verifies the restored copy. No P6 published-gold hold is involved.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/metering"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	_ "github.com/lib/pq"
)

const (
	drPhaseEnv    = "RECOVERY_DRILL_PHASE"
	drConfigEnv   = "RECOVERY_DRILL_CONFIG"
	drOperator    = "01999999-0000-7000-8000-0000000000d1"
	drPrincipal   = "01999999-0000-7000-8000-0000000000d2"
	drTrace       = "0123456789abcdef0123456789abcdef"
	drSpan        = "0123456789abcdef"
	drHoldReason  = "Litigation matter DR-1"
	drZeroHash    = "0000000000000000000000000000000000000000000000000000000000000000"
	drPackQuality = kernel.PackID("quality")
	drPackDEP     = kernel.PackID("dataeval")
)

var drInstall = kernel.Entitlements{drPackQuality: kernel.PackEnabled, drPackDEP: kernel.PackEnabled}

func TestRecoveryLegalHoldBlocksOffboard(t *testing.T) {
	heldAt := time.Date(2026, 9, 29, 10, 0, 0, 0, time.UTC)
	held := tenancy.LegalHold{Held: true, Reason: drHoldReason, HeldAt: &heldAt, ActorID: drPrincipal}

	// Every offboard step from every state a restored tenant can be in is refused while
	// the hold is held, and the state is unchanged (FAILED_PRECONDITION, not a 5xx).
	for _, tc := range []struct {
		from       tenancy.TenantLifecycleState
		transition tenancy.LifecycleTransition
	}{
		{tenancy.LifecycleActive, tenancy.TransitionOffboardBegin},
		{tenancy.LifecycleSuspended, tenancy.TransitionOffboardBegin},
		{tenancy.LifecycleOffboarding, tenancy.TransitionOffboardComplete},
	} {
		got, err := tenancy.NextState(tc.from, tc.transition, held)
		if !errors.Is(err, tenancy.ErrLegalHold) || !errors.Is(err, tenancy.ErrFailedPrecondition) || got != tc.from {
			t.Fatalf("held %s --%s--> %q, %v; want unchanged + ErrLegalHold", tc.from, tc.transition, got, err)
		}
		if got, err := tenancy.NextState(tc.from, tc.transition, tenancy.LegalHold{}); err != nil || got == tc.from {
			t.Fatalf("released %s --%s--> %q, %v; hold must be the only blocker", tc.from, tc.transition, got, err)
		}
	}
	// Suspend/resume are not destructive and stay available under hold (degraded ops).
	if got, err := tenancy.NextState(tenancy.LifecycleActive, tenancy.TransitionSuspend, held); err != nil || got != tenancy.LifecycleSuspended {
		t.Fatalf("suspend under hold = %q, %v", got, err)
	}
	if got, err := tenancy.NextState(tenancy.LifecycleSuspended, tenancy.TransitionResume, held); err != nil || got != tenancy.LifecycleActive {
		t.Fatalf("resume under hold = %q, %v", got, err)
	}

	// A restored snapshot carries the hold in the public lifecycle view; decoding it with
	// unknown fields rejected must preserve the hold, and it must still block offboard.
	restored := `{"id":"01999999-0000-7000-8000-000000000001","organization_id":"01999999-0000-7000-8000-000000000002",` +
		`"slug":"dr-held","state":"suspended","lifecycle_revision":3,"state_changed_at":"2026-09-29T10:00:01Z",` +
		`"legal_hold":{"held":true,"reason":"` + drHoldReason + `","held_at":"2026-09-29T10:00:00Z","actor_id":"` + drPrincipal + `"}}`
	var view tenancy.TenantLifecycle
	dec := json.NewDecoder(strings.NewReader(restored))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&view); err != nil {
		t.Fatal(err)
	}
	if !view.LegalHold.Held || view.LegalHold.Reason != drHoldReason || view.LegalHold.ActorID != drPrincipal || view.LegalHold.HeldAt == nil || !view.LegalHold.HeldAt.Equal(heldAt) {
		t.Fatalf("restored hold lost fields: %+v", view.LegalHold)
	}
	if got, err := tenancy.NextState(view.State, tenancy.TransitionOffboardBegin, view.LegalHold); !errors.Is(err, tenancy.ErrLegalHold) || got != tenancy.LifecycleSuspended {
		t.Fatalf("restored held tenant offboard = %q, %v", got, err)
	}
	roundTrip, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var again tenancy.TenantLifecycle
	if err = json.Unmarshal(roundTrip, &again); err != nil || !again.LegalHold.Held {
		t.Fatalf("hold did not survive a second round trip: %s %v", roundTrip, err)
	}
	// Offboarded is terminal: a restore must never resurrect an offboarded tenant.
	for _, transition := range []tenancy.LifecycleTransition{tenancy.TransitionResume, tenancy.TransitionSuspend, tenancy.TransitionOffboardBegin} {
		if got, err := tenancy.NextState(tenancy.LifecycleOffboarded, transition, tenancy.LegalHold{}); !errors.Is(err, tenancy.ErrIllegalTransition) || got != tenancy.LifecycleOffboarded {
			t.Fatalf("offboarded --%s--> %q, %v", transition, got, err)
		}
	}

	if os.Getenv(drPhaseEnv) != "verify-promoted" {
		t.Log("restored-database leg runs inside scripts/dr/restore_staging.sh (RECOVERY_DRILL_PHASE=verify-promoted)")
		return
	}
	d := openDrill(t)
	tenantID := d.state.Tenants["held"].View.ID
	before := d.auditChain(t, tenantID)
	_, err = d.lifecycle.Offboard(d.actor(t, tenantID, "offboard-held"), tenantID, tenancy.OffboardInput{Stage: "begin"})
	if !errors.Is(err, tenancy.ErrLegalHold) || !errors.Is(err, tenancy.ErrFailedPrecondition) {
		t.Fatalf("restored held tenant Offboard = %v, want ErrLegalHold", err)
	}
	after, err := d.lifecycle.Get(d.actor(t, tenantID, "get-held"), tenantID)
	if err != nil || after.State != tenancy.LifecycleSuspended || !after.LegalHold.Held {
		t.Fatalf("restored held tenant after refused offboard = %+v, %v", after, err)
	}
	chain := d.auditChain(t, tenantID)
	if len(chain) != len(before)+1 || chain[len(chain)-1].previous != before[len(before)-1].hash {
		t.Fatalf("denied offboard must append exactly one audit row chained to the restored head (%d -> %d)", len(before), len(chain))
	}
	var denied int
	if err := d.admin.QueryRow("SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND action='tenant.offboard' AND outcome='denied'", tenantID).Scan(&denied); err != nil || denied != 1 {
		t.Fatalf("denied offboard audit rows = %d, %v", denied, err)
	}
	d.record("legal_hold_blocks_offboard_on_restored_database")
	d.flush(t, "legal-hold")
}

// ---- drill harness ---------------------------------------------------------------

type drConfig struct {
	AdminDSN       string `json:"admin_dsn"`
	AppDSN         string `json:"app_dsn"`
	ObjectEndpoint string `json:"object_endpoint"`
	ObjectBucket   string `json:"object_bucket"`
	ObjectAccess   string `json:"object_access"`
	ObjectSecret   string `json:"object_secret"`
	StateFile      string `json:"state_file"`
	ResultDir      string `json:"result_dir"`
}

type drObject struct {
	Key     string `json:"key"`
	SHA256  string `json:"sha256"`
	Pointer string `json:"pointer"`
}

type drTenant struct {
	View         tenancy.TenantLifecycle `json:"view"`
	AuditCount   int                     `json:"audit_count"`
	AuditHead    string                  `json:"audit_head"`
	OutboxCount  int                     `json:"outbox_count"`
	Entitlements map[string]string       `json:"entitlements"`
	Objects      []drObject              `json:"objects"`
}

type drState struct {
	Tenants    map[string]drTenant `json:"tenants"`
	Ledger     map[string]int      `json:"ledger"`
	PostBackup *struct {
		TenantID  string `json:"tenant_id"`
		ObjectKey string `json:"object_key"`
		Pack      string `json:"pack"`
		Before    string `json:"before"`
	} `json:"post_backup,omitempty"`
}

type drill struct {
	cfg       drConfig
	admin     *sql.DB
	app       *sql.DB
	lifecycle *tenancy.Lifecycle
	ents      *entitlement.Store
	objects   *object.Store
	state     drState
	checks    []string
	seq       int
}

type drLink struct{ previous, hash string }

func openDrill(t *testing.T) *drill {
	t.Helper()
	path := os.Getenv(drConfigEnv)
	if path == "" {
		t.Fatalf("%s is required when %s is set", drConfigEnv, drPhaseEnv)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("drill config unreadable")
	}
	d := &drill{}
	if err = json.Unmarshal(raw, &d.cfg); err != nil {
		t.Fatal("drill config invalid")
	}
	if d.admin, err = sql.Open("postgres", d.cfg.AdminDSN); err != nil {
		t.Fatal("admin database unavailable")
	}
	if d.app, err = sql.Open("postgres", d.cfg.AppDSN); err != nil {
		t.Fatal("app database unavailable")
	}
	t.Cleanup(func() { _ = d.admin.Close(); _ = d.app.Close() })
	store, err := tenancy.NewPostgres(d.app, tenancy.TopologyPooled)
	if err != nil {
		t.Fatal(err)
	}
	d.lifecycle = tenancy.NewLifecycle(d.app, store, metering.Journal{})
	d.ents = entitlement.NewPostgres(d.app, audit.AuditWriter{}, events.OutboxWriter{}, drInstall)
	if d.objects, err = object.New(d.cfg.ObjectEndpoint, d.cfg.ObjectBucket, d.cfg.ObjectAccess, d.cfg.ObjectSecret); err != nil {
		t.Fatal("object store unavailable")
	}
	if raw, err = os.ReadFile(d.cfg.StateFile); err == nil {
		if err = json.Unmarshal(raw, &d.state); err != nil {
			t.Fatal("drill state invalid")
		}
	}
	return d
}

func drUUIDv7() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (d *drill) actor(t *testing.T, tenantID, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	d.seq++
	return tenancy.WithLifecycleActor(ctx, tenancy.LifecycleActor{PrincipalID: drPrincipal, Role: "admin", RequestID: drUUIDv7(),
		TraceID: drTrace, SpanID: drSpan, IdempotencyKey: fmt.Sprintf("dr-%s-%d-%s", key, d.seq, drUUIDv7()[24:])})
}

func (d *drill) mutation(key string) entitlement.VerifiedMutation {
	d.seq++
	return entitlement.VerifiedMutation{Role: "admin", PrincipalID: drPrincipal, RequestID: drUUIDv7(), TraceID: drTrace, SpanID: drSpan,
		IdempotencyKey: fmt.Sprintf("dr-%s-%d-%s", key, d.seq, drUUIDv7()[24:])}
}

func (d *drill) record(check string) { d.checks = append(d.checks, check) }

func (d *drill) flush(t *testing.T, name string) {
	t.Helper()
	if d.cfg.ResultDir == "" {
		return
	}
	raw, _ := json.MarshalIndent(map[string]any{"phase": os.Getenv(drPhaseEnv), "checks": d.checks, "result": "pass"}, "", "  ")
	if err := os.WriteFile(d.cfg.ResultDir+"/"+os.Getenv(drPhaseEnv)+"-"+name+".json", raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// auditChain recomputes the tenant's chain with both the database hash function and the
// Go audit.HashEvent, and checks linkage from the zero hash.
func (d *drill) auditChain(t *testing.T, tenantID string) []drLink {
	t.Helper()
	rows, err := d.admin.Query(`SELECT id::text, tenant_id::text, occurred_at, actor, action, resource, outcome, request_id, trace_id,
		policy_bundle, payload_redacted::text, previous_hash, event_hash,
		event_hash = audit_crypto.audit_hash(id, tenant_id, occurred_at, actor, action, resource, outcome, request_id, trace_id,
			policy_bundle, payload_redacted::text, previous_hash)
		FROM audit_events WHERE tenant_id = $1 ORDER BY sequence`, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var chain []drLink
	previous := drZeroHash
	for rows.Next() {
		var e audit.Event
		var payload string
		var dbValid bool
		if err := rows.Scan(&e.ID, &e.TenantID, &e.OccurredAt, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.RequestID, &e.TraceID,
			&e.PolicyBundle, &payload, &e.PreviousHash, &e.EventHash, &dbValid); err != nil {
			t.Fatal(err)
		}
		e.Payload = json.RawMessage(payload)
		if e.PreviousHash != previous || !dbValid || audit.HashEvent(e, e.PreviousHash) != e.EventHash {
			t.Fatalf("audit chain broken for tenant at row %d", len(chain)+1)
		}
		chain = append(chain, drLink{previous: e.PreviousHash, hash: e.EventHash})
		previous = e.EventHash
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return chain
}

func (d *drill) count(t *testing.T, query, tenantID string) int {
	t.Helper()
	var n int
	if err := d.admin.QueryRow(query, tenantID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (d *drill) entitlementRows(t *testing.T, tenantID string) map[string]string {
	t.Helper()
	rows, err := d.admin.Query("SELECT pack_id, state FROM entitlements WHERE tenant_id=$1", tenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var pack, state string
		if err := rows.Scan(&pack, &state); err != nil {
			t.Fatal(err)
		}
		out[pack] = state
	}
	return out
}

func (d *drill) ledger(t *testing.T) map[string]int {
	t.Helper()
	rows, err := d.admin.Query("SELECT module, max(version) FROM platform_migration_ledger GROUP BY module")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var module string
		var version int
		if err := rows.Scan(&module, &version); err != nil {
			t.Fatal(err)
		}
		out[module] = version
	}
	return out
}

func (d *drill) snapshot(t *testing.T, tenantID string, objects []drObject) drTenant {
	t.Helper()
	view, err := d.lifecycle.Get(d.actor(t, tenantID, "snapshot"), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	chain := d.auditChain(t, tenantID)
	head := drZeroHash
	if len(chain) > 0 {
		head = chain[len(chain)-1].hash
	}
	return drTenant{View: view, AuditCount: len(chain), AuditHead: head,
		OutboxCount:  d.count(t, "SELECT count(*) FROM outbox_events WHERE tenant_id=$1", tenantID),
		Entitlements: d.entitlementRows(t, tenantID), Objects: objects}
}

// putDataset stores a manifest and a record payload through the P0 ObjectStore and
// records their pointers in the DEP dataset tables, as the dataset module does.
func (d *drill) putDataset(t *testing.T, tenantID, slug string) []drObject {
	t.Helper()
	manifest := []byte(`{"dataset":"` + slug + `","records":1}`)
	record := []byte(`{"trajectory":"` + slug + `-0001"}`)
	var out []drObject
	for _, item := range []struct {
		relative, pointer string
		body              []byte
	}{{"datasets/dr/manifest.json", "dataset_versions.manifest_ref", manifest}, {"datasets/dr/records/0001.json", "dataset_records.payload_ref", record}} {
		if err := d.objects.Put(object.ObjectRef{TenantID: tenantID, Key: item.relative, Encryption: "AES256"}, item.body); err != nil {
			t.Fatalf("object put: %v", err)
		}
		key, err := object.TenantKey(tenantID, item.relative)
		if err != nil {
			t.Fatal(err)
		}
		ref, _, err := d.objects.Get(tenantID, key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, drObject{Key: key, SHA256: ref.SHA256, Pointer: item.pointer})
	}
	dataset, version, rec := drUUIDv7(), drUUIDv7(), drUUIDv7()
	now := time.Now().UTC()
	tx, err := d.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{"SELECT set_config('app.tenant_id', $1, true)", []any{tenantID}},
		{`INSERT INTO datasets (id, tenant_id, name, purposes, state, created_at, updated_at, idempotency_key)
			VALUES ($1, $2, $3, '{review}', 'published', $4, $4, $5)`, []any{dataset, tenantID, "dr " + slug, now, "dr-ds-" + dataset}},
		{`INSERT INTO dataset_versions (id, tenant_id, dataset_id, ordinal, record_count, manifest_ref, manifest_sha256, published_at, published_by, idempotency_key)
			VALUES ($1, $2, $3, 1, 1, $4, $5, $6, $7, $8)`, []any{version, tenantID, dataset, out[0].Key, out[0].SHA256, now, drPrincipal, "dr-dv-" + version}},
		{`INSERT INTO dataset_records (id, tenant_id, dataset_id, payload_ref, trajectory_schema, classification, purposes, state, created_at, idempotency_key)
			VALUES ($1, $2, $3, $4, 'trajectory.v1', '{INTERNAL}', '{review}', 'accepted', $5, $6)`, []any{rec, tenantID, dataset, "datasets/dr/records/0001.json", now, "dr-dr-" + rec}},
	} {
		if _, err := tx.Exec(stmt.sql, stmt.args...); err != nil {
			t.Fatalf("dataset pointer fixture: %v", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (d *drill) writeState(t *testing.T) {
	t.Helper()
	raw, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(d.cfg.StateFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryDrillPhase(t *testing.T) {
	phase := os.Getenv(drPhaseEnv)
	if phase == "" {
		t.Skip("restore drill harness; run through scripts/dr/restore_staging.sh")
	}
	d := openDrill(t)
	switch phase {
	case "seed":
		d.seed(t)
	case "post-backup":
		d.postBackup(t)
	case "verify-degraded":
		d.verifyDegraded(t)
	case "verify-promoted":
		d.verifyPromoted(t)
	default:
		t.Fatalf("unknown drill phase %q", phase)
	}
	d.flush(t, "drill")
}

func (d *drill) seed(t *testing.T) {
	if err := d.objects.EnsurePrivateBucket(); err != nil {
		t.Fatalf("bucket: %v", err)
	}
	d.state = drState{Tenants: map[string]drTenant{}}
	ids := map[string]string{}
	for _, role := range []string{"held", "active", "offboarded"} {
		view, err := d.lifecycle.Onboard(d.actor(t, drOperator, "onboard-"+role), tenancy.OnboardInput{Slug: "dr-" + role, OrganizationName: "DR " + role})
		if err != nil {
			t.Fatalf("onboard %s: %v", role, err)
		}
		ids[role] = view.ID
	}
	held := true
	if _, err := d.lifecycle.SetLegalHold(d.actor(t, ids["held"], "hold"), ids["held"], tenancy.LegalHoldInput{Held: &held, Reason: drHoldReason}); err != nil {
		t.Fatalf("legal hold: %v", err)
	}
	if _, err := d.lifecycle.Suspend(d.actor(t, ids["held"], "suspend"), ids["held"]); err != nil {
		t.Fatalf("suspend held: %v", err)
	}
	for _, stage := range []string{"begin", "complete"} {
		if _, err := d.lifecycle.Offboard(d.actor(t, ids["offboarded"], "offboard-"+stage), ids["offboarded"], tenancy.OffboardInput{Stage: stage}); err != nil {
			t.Fatalf("offboard %s: %v", stage, err)
		}
	}
	for role, packs := range map[string]map[kernel.PackID]kernel.PackState{
		"held":   {drPackQuality: kernel.PackEnabled},
		"active": {drPackQuality: kernel.PackEnabled, drPackDEP: kernel.PackLicensed},
	} {
		for pack, state := range packs {
			ctx, _ := tenancy.WithTenant(context.Background(), ids[role])
			if err := d.ents.Set(ctx, d.mutation("ent"), pack, state); err != nil {
				t.Fatalf("entitlement %s/%s: %v", role, pack, err)
			}
		}
	}
	for _, role := range []string{"held", "active", "offboarded"} {
		objects := d.putDataset(t, ids[role], role)
		d.state.Tenants[role] = d.snapshot(t, ids[role], objects)
	}
	if !d.state.Tenants["held"].View.LegalHold.Held || d.state.Tenants["offboarded"].View.State != tenancy.LifecycleOffboarded {
		t.Fatalf("seed state unexpected: %+v", d.state.Tenants)
	}
	d.state.Ledger = d.ledger(t)
	d.writeState(t)
	d.record("seeded_via_real_lifecycle_entitlement_audit_outbox_objectstore")
}

// postBackup writes after the backup was taken; the restore point must not contain it.
func (d *drill) postBackup(t *testing.T) {
	tenantID := d.state.Tenants["active"].View.ID
	ctx, _ := tenancy.WithTenant(context.Background(), tenantID)
	if err := d.ents.Set(ctx, d.mutation("late"), drPackQuality, kernel.PackOff); err != nil {
		t.Fatalf("post-backup entitlement: %v", err)
	}
	if err := d.objects.Put(object.ObjectRef{TenantID: tenantID, Key: "datasets/dr/late.json", Encryption: "AES256"}, []byte(`{"late":"true"}`)); err != nil {
		t.Fatalf("post-backup object: %v", err)
	}
	key, _ := object.TenantKey(tenantID, "datasets/dr/late.json")
	d.state.PostBackup = &struct {
		TenantID  string `json:"tenant_id"`
		ObjectKey string `json:"object_key"`
		Pack      string `json:"pack"`
		Before    string `json:"before"`
	}{tenantID, key, string(drPackQuality), string(kernel.PackEnabled)}
	d.writeState(t)
	d.record("post_backup_writes_committed_on_source")
}

func (d *drill) verifyRestoredState(t *testing.T) {
	if got := d.ledger(t); fmt.Sprint(got) != fmt.Sprint(d.state.Ledger) {
		t.Fatalf("migration ledger %v, want %v", got, d.state.Ledger)
	}
	d.record("migration_ledger_matches_backup")
	roles := make([]string, 0, len(d.state.Tenants))
	for role := range d.state.Tenants {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	for _, role := range roles {
		want := d.state.Tenants[role]
		id := want.View.ID
		got := d.snapshot(t, id, want.Objects)
		gotView, _ := json.Marshal(got.View)
		wantView, _ := json.Marshal(want.View)
		if string(gotView) != string(wantView) {
			t.Fatalf("%s tenant view\n got %s\nwant %s", role, gotView, wantView)
		}
		if got.AuditCount != want.AuditCount || got.AuditHead != want.AuditHead {
			t.Fatalf("%s audit chain %d/%s, want %d/%s", role, got.AuditCount, got.AuditHead, want.AuditCount, want.AuditHead)
		}
		if got.OutboxCount != want.OutboxCount {
			t.Fatalf("%s outbox rows %d, want %d", role, got.OutboxCount, want.OutboxCount)
		}
		if fmt.Sprint(got.Entitlements) != fmt.Sprint(want.Entitlements) {
			t.Fatalf("%s entitlements %v, want %v", role, got.Entitlements, want.Entitlements)
		}
		ctx, _ := tenancy.WithTenant(context.Background(), id)
		for pack, state := range want.Entitlements {
			resolved, err := d.ents.State(ctx, kernel.PackID(pack))
			if err != nil || string(resolved) != state {
				t.Fatalf("%s entitlement.State(%s) = %s, %v; want %s", role, pack, resolved, err, state)
			}
		}
		for _, obj := range want.Objects {
			ref, body, err := d.objects.Get(id, obj.Key)
			if err != nil || ref.SHA256 != obj.SHA256 || len(body) == 0 {
				t.Fatalf("%s object pointer %s did not resolve: %v", role, obj.Pointer, err)
			}
		}
		// Every pointer persisted in the restored database resolves with a matching digest.
		rows, err := d.admin.Query(`SELECT manifest_ref, manifest_sha256 FROM dataset_versions WHERE tenant_id=$1
			UNION ALL SELECT payload_ref, '' FROM dataset_records WHERE tenant_id=$1`, id)
		if err != nil {
			t.Fatal(err)
		}
		pointers := 0
		for rows.Next() {
			var ref, sum string
			if err := rows.Scan(&ref, &sum); err != nil {
				t.Fatal(err)
			}
			key := ref
			if !strings.HasPrefix(ref, "tenants/") {
				if key, err = object.TenantKey(id, ref); err != nil {
					t.Fatalf("%s payload_ref escapes the tenant prefix", role)
				}
			}
			got, _, err := d.objects.Get(id, key)
			if err != nil || (sum != "" && got.SHA256 != sum) {
				t.Fatalf("%s dangling or mismatched pointer: %v", role, err)
			}
			pointers++
		}
		_ = rows.Close()
		if pointers != len(want.Objects) {
			t.Fatalf("%s restored pointers = %d, want %d", role, pointers, len(want.Objects))
		}
	}
	d.record("tenant_rows_and_lifecycle_views_match_backup")
	d.record("legal_hold_state_and_actor_identity_preserved")
	d.record("audit_hash_chain_verified_db_and_go")
	d.record("outbox_rows_preserved")
	d.record("entitlements_match_backup")
	d.record("object_pointers_resolve_with_matching_sha256")

	// Cross-tenant isolation survives restore: foreign reads look like absent ones.
	held, active := d.state.Tenants["held"], d.state.Tenants["active"]
	if _, err := d.lifecycle.Get(d.actor(t, active.View.ID, "foreign"), held.View.ID); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("cross-tenant lifecycle read = %v, want ErrNotFound", err)
	}
	_, _, foreign := d.objects.Get(active.View.ID, held.Objects[0].Key)
	_, _, absent := d.objects.Get(active.View.ID, "tenants/"+active.View.ID+"/datasets/dr/absent.json")
	if !errors.Is(foreign, object.ErrNotFound) || !errors.Is(absent, object.ErrNotFound) {
		t.Fatalf("cross-tenant object read = %v / %v, want ErrNotFound", foreign, absent)
	}
	d.record("cross_tenant_reads_indistinguishable_404")

	if pb := d.state.PostBackup; pb != nil {
		if _, _, err := d.objects.Get(pb.TenantID, pb.ObjectKey); !errors.Is(err, object.ErrNotFound) {
			t.Fatalf("post-backup object present after restore: %v", err)
		}
		if got := d.entitlementRows(t, pb.TenantID)[pb.Pack]; got != pb.Before {
			t.Fatalf("post-backup entitlement change present after restore: %s", got)
		}
		d.record("restore_point_excludes_post_backup_writes")
	}
}

func (d *drill) verifyDegraded(t *testing.T) {
	var canRead, canWrite bool
	if err := d.app.QueryRow("SELECT has_table_privilege('tenants', 'SELECT'), has_column_privilege('tenants', 'state', 'UPDATE') OR has_table_privilege('audit_events', 'INSERT')").Scan(&canRead, &canWrite); err != nil || !canRead || canWrite {
		t.Fatalf("degraded app role read=%v write=%v (%v), want read-only", canRead, canWrite, err)
	}
	d.verifyRestoredState(t)
	active := d.state.Tenants["active"].View.ID
	if _, err := d.lifecycle.Suspend(d.actor(t, active, "degraded-suspend"), active); !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatalf("degraded lifecycle write = %v, want ErrUnavailable (read-only control API)", err)
	}
	ctx, _ := tenancy.WithTenant(context.Background(), active)
	if err := d.ents.Set(ctx, d.mutation("degraded"), drPackQuality, kernel.PackOff); !errors.Is(err, entitlement.ErrUnavailable) {
		t.Fatalf("degraded entitlement write = %v, want ErrUnavailable", err)
	}
	if err := d.lifecycle.Admit(d.actor(t, active, "degraded-eval"), tenancy.WorkEvaluationRun); !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatalf("degraded evaluation admission = %v, want ErrUnavailable (no new evals)", err)
	}
	if view, err := d.lifecycle.Get(d.actor(t, active, "degraded-read"), active); err != nil || view.State != tenancy.LifecycleActive {
		t.Fatalf("degraded read = %+v, %v", view, err)
	}
	if got := d.auditChain(t, active); len(got) != d.state.Tenants["active"].AuditCount {
		t.Fatalf("degraded mode wrote audit rows: %d", len(got))
	}
	d.record("degraded_mode_read_only_control_api")
	d.record("degraded_mode_no_new_evals")
}

func (d *drill) verifyPromoted(t *testing.T) {
	var state, insert bool
	if err := d.app.QueryRow("SELECT has_column_privilege('tenants', 'state', 'UPDATE'), has_table_privilege('audit_events', 'INSERT')").Scan(&state, &insert); err != nil || !state || !insert {
		t.Fatalf("promotion did not re-apply the dumped ACLs: tenants.state UPDATE=%v audit INSERT=%v (%v)", state, insert, err)
	}
	var tenantUpdate bool
	if err := d.app.QueryRow("SELECT has_column_privilege('tenants', 'slug', 'UPDATE')").Scan(&tenantUpdate); err != nil || tenantUpdate {
		t.Fatalf("promotion widened ACLs: tenants.slug UPDATE=%v (%v)", tenantUpdate, err)
	}
	d.record("promotion_restores_exact_acls")
	active := d.state.Tenants["active"]
	if err := d.lifecycle.Admit(d.actor(t, active.View.ID, "promoted-eval"), tenancy.WorkEvaluationRun); err != nil {
		t.Fatalf("promoted evaluation admission = %v", err)
	}
	held := d.state.Tenants["held"].View.ID
	if err := d.lifecycle.Admit(d.actor(t, held, "held-eval"), tenancy.WorkEvaluationRun); !errors.Is(err, tenancy.ErrTenantNotActive) {
		t.Fatalf("restored suspended tenant admission = %v, want ErrTenantNotActive", err)
	}
	off := d.state.Tenants["offboarded"].View.ID
	if _, err := d.lifecycle.Resume(d.actor(t, off, "resurrect"), off); !errors.Is(err, tenancy.ErrIllegalTransition) {
		t.Fatalf("restored offboarded tenant resume = %v, want ErrIllegalTransition", err)
	}
	d.record("offboarded_tenant_not_resurrected")
	before := d.auditChain(t, active.View.ID)
	ctx, _ := tenancy.WithTenant(context.Background(), active.View.ID)
	if err := d.ents.Set(ctx, d.mutation("continuity"), drPackDEP, kernel.PackEnabled); err != nil {
		t.Fatalf("post-restore write: %v", err)
	}
	after := d.auditChain(t, active.View.ID)
	if len(after) != len(before)+1 || after[len(after)-1].previous != active.AuditHead {
		t.Fatalf("post-restore audit row must chain to the restored head")
	}
	d.record("audit_chain_continues_from_restored_head")
	d.record("evaluations_admitted_after_promotion")
}
