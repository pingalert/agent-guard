//go:build integration

package main

import (
	"context"
	"database/sql"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

// kcGuard is the kill guard the control-api and worker compositions give HITL: the tenant's
// live kill_records over db.
func kcGuard(t *testing.T, db *sql.DB) *kill.Guard {
	t.Helper()
	g, err := kill.NewGuard(kill.PostgresChecker{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// kcInsertApproval inserts (as the migration superuser) a pending approval request of tenant A filed by
// the fixture agent for run, and returns its id.
func kcInsertApproval(t *testing.T, fx *aeFx, run string) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	resource, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err = fx.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
			environment, args_ref, args_sha256, risk_score, requester_principal_id, requester_principal_type, run_bound, created_at, expires_at,
			idempotency_key, request_sha256)
		VALUES ($1,$2,$3,'payments.refund.execute',1,'refund',$4,'ci',$5,$6,70,$7,'agent',true,$8,$9,$10,$11)`,
		id, tenantA, run, resource, "tenants/"+tenantA+"/hitl/approvals/"+id+"/invocation.json", strings.Repeat("b", 64), fx.agentID,
		now, now.Add(time.Hour), "kc-approval-"+id, strings.Repeat("c", 64)); err != nil {
		t.Fatalf("insert approval: %v", err)
	}
	return id
}

// kcInsertOwnedVersionKill inserts an agent_version kill that names its agent (an owned version kill).
func kcInsertOwnedVersionKill(t *testing.T, admin *sql.DB, tenant, version, agent string) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, agent_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
		VALUES ($1,$2,'agent_version',$3,$4,'containment test',$5,$6,$7,$8)`, id, tenant, version, agent, principalA,
		time.Now().Add(-time.Minute).UTC(), "kc-"+id, strings.Repeat("a", 64)); err != nil {
		t.Fatalf("insert owned version kill: %v", err)
	}
	return id
}

// kcCounter is control_api_kill_containment_total{kind,result} on reg (result "": the sum over every
// result of the kind), and whether such a series exists.
func kcCounter(t *testing.T, reg *prometheus.Registry, kind, result string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	total, found := 0.0, false
	for _, f := range families {
		if f.GetName() != "control_api_kill_containment_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["kind"] == kind && (result == "" || labels["result"] == result) {
				total, found = total+m.GetCounter().GetValue(), true
			}
		}
	}
	return total, found
}

// TestKillContainmentOverPostgres: the production pass over the composed database. While
// another session holds the pass lock it stands by; under a version kill it ends the version's live
// runs (running and taint_lost) cancelled under the kill's keys and expires the pending request of a
// covered run, with one kill.contain row; a second pass repeats nothing; an owned version kill covers
// every version of its agent (version_unproven); an agent kill ends the agent's new run.
func TestKillContainmentOverPostgres(t *testing.T) {
	fx := newRunTaintFx(t, false)
	v1, v2 := fx.version(t, "kc-v1", nil), fx.version(t, "kc-v2", nil)
	r1, r2 := fx.startAttached(t, v1.id, "kc-r1"), fx.startAttached(t, v1.id, "kc-r2")
	r3 := fx.startAttached(t, v2.id, "kc-r3")
	if _, err := fx.admin.Exec(`UPDATE agent_runs SET state = 'taint_lost' WHERE id = $1`, r2); err != nil {
		t.Fatal(err)
	}
	q1, q3 := kcInsertApproval(t, fx, r1), kcInsertApproval(t, fx, r3)
	c, err := fx.d.newKillContainment()
	if err != nil {
		t.Fatal(err)
	}
	pass := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c.pass(ctx)
	}
	runState := func(run string) string {
		t.Helper()
		var s string
		if err := fx.admin.QueryRow(`SELECT state::text FROM agent_runs WHERE id = $1`, run).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	approvalState := func(id string) string {
		t.Helper()
		var s string
		if err := fx.admin.QueryRow(`SELECT state FROM hitl_approval_requests WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	expiredReason := func(id string) (string, string) {
		t.Helper()
		var reason, digest sql.NullString
		if err := fx.admin.QueryRow(`SELECT payload->'data'->>'reason', payload->'data'->>'kill_id_sha256' FROM outbox_events
			WHERE tenant_id = $1 AND aggregate_id = $2 AND event_type = 'agp.approval.expired'`, tenantA, id).Scan(&reason, &digest); err != nil {
			t.Fatalf("expired event of %s: %v", id, err)
		}
		return reason.String, digest.String
	}
	cancelKey := func(run string) string {
		t.Helper()
		var key string
		if err := fx.admin.QueryRow(`SELECT idempotency_key FROM outbox_events WHERE tenant_id = $1 AND aggregate_id = $2
			AND event_type = 'agp.agent.run.cancelled'`, tenantA, run).Scan(&key); err != nil {
			t.Fatalf("cancelled event of %s: %v", run, err)
		}
		return key
	}
	underPrefix := func(key, killID, target string) bool {
		prefix := kill.ContainmentPrefix(killID, target)
		return strings.HasPrefix(key, prefix+":") && key != prefix
	}
	containRows := func(tenant string) int {
		return fx.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'kill.contain'`, tenant)
	}
	containRow := func(killID string) map[string]string {
		t.Helper()
		var actor, approvals, resumes, runs string
		if err := fx.admin.QueryRow(`SELECT actor, payload_redacted->>'approvals_expired', payload_redacted->>'approval_resumes_failed',
			payload_redacted->>'runs_cancelled' FROM audit_events WHERE tenant_id = $1 AND action = 'kill.contain'
			AND payload_redacted->>'kill_id_sha256' = $2`, tenantA, kill.IDDigest(killID)).Scan(&actor, &approvals, &resumes, &runs); err != nil {
			t.Fatalf("kill.contain row of %s: %v", killID, err)
		}
		return map[string]string{"actor": actor, "approvals_expired": approvals, "approval_resumes_failed": resumes, "runs_cancelled": runs}
	}
	events := func() int {
		return fx.count(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1`, tenantA)
	}

	// 1. Another session holds the pass lock: the pass stands by and changes nothing.
	holder, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.Exec(`SELECT pg_advisory_xact_lock($1::int4, $2::int4)`, killHeartbeatLockClass, killContainLockID); err != nil {
		_ = holder.Rollback()
		t.Fatal(err)
	}
	pass()
	standby, _ := kcCounter(t, fx.d.metrics.registry, containPass, containStandby)
	done, _ := kcCounter(t, fx.d.metrics.registry, containPass, containDone)
	if standby != 1 || done != 0 || runState(r1) != "running" || approvalState(q1) != "pending" {
		t.Fatalf("step 1: a pass under another session's lock: standby %v done %v, R1 %s, Q1 %s", standby, done, runState(r1), approvalState(q1))
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}

	// 2. A version kill on v1 in tenant A and a tenant kill in tenant B.
	versionKill := kgInsertKill(t, fx.admin, tenantA, "agent_version", v1.id)
	kgInsertKill(t, fx.admin, tenantB, "tenant", tenantB)
	pass()
	if got := []string{runState(r1), runState(r2), runState(r3)}; got[0] != "cancelled" || got[1] != "cancelled" || got[2] != "running" {
		t.Fatalf("step 2: runs R1 R2 R3 = %v, want cancelled cancelled running", got)
	}
	if approvalState(q1) != "expired" || approvalState(q3) != "pending" {
		t.Fatalf("step 2: Q1 %s, Q3 %s; want expired and pending", approvalState(q1), approvalState(q3))
	}
	if reason, digest := expiredReason(q1); reason != kill.ReasonKillSwitch || digest != kill.IDDigest(versionKill) {
		t.Fatalf("step 2: Q1's expired event reason %q digest %q", reason, digest)
	}
	for _, run := range []string{r1, r2} {
		if key := cancelKey(run); !underPrefix(key, versionKill, run) {
			t.Fatalf("step 2: run %s cancelled under %q, want a key under %s:", run, key, kill.ContainmentPrefix(versionKill, run))
		}
	}
	if n := containRows(tenantA); n != 1 {
		t.Fatalf("step 2: %d kill.contain rows in tenant A, want 1", n)
	}
	want := map[string]string{"actor": "service:kill-containment", "approvals_expired": "1", "approval_resumes_failed": "0", "runs_cancelled": "2"}
	if got := containRow(versionKill); !maps.Equal(got, want) {
		t.Fatalf("step 2: kill.contain row %v, want %v", got, want)
	}
	if n := containRows(tenantB); n != 0 {
		t.Fatalf("step 2: %d kill.contain rows in tenant B, want 0", n)
	}

	// 3. Another pass repeats nothing.
	before := events()
	pass()
	if n := containRows(tenantA); n != 1 || events() != before || runState(r3) != "running" || approvalState(q3) != "pending" {
		t.Fatalf("step 3: kill.contain rows %d, events %d -> %d, R3 %s, Q3 %s", n, before, events(), runState(r3), approvalState(q3))
	}

	// 4. An owned version kill on v1 covers every version of the agent: R3 (v2) ends and Q3 expires
	// with version_unproven.
	owned := kcInsertOwnedVersionKill(t, fx.admin, tenantA, v1.id, fx.agentID)
	pass()
	if runState(r3) != "cancelled" || approvalState(q3) != "expired" {
		t.Fatalf("step 4: R3 %s, Q3 %s; want cancelled and expired", runState(r3), approvalState(q3))
	}
	if reason, digest := expiredReason(q3); reason != kill.ReasonVersionUnproven || digest != kill.IDDigest(owned) {
		t.Fatalf("step 4: Q3's expired event reason %q digest %q", reason, digest)
	}
	if key := cancelKey(r3); !underPrefix(key, owned, r3) {
		t.Fatalf("step 4: R3 cancelled under %q", key)
	}
	want = map[string]string{"actor": "service:kill-containment", "approvals_expired": "1", "approval_resumes_failed": "0", "runs_cancelled": "1"}
	if n, got := containRows(tenantA), containRow(owned); n != 2 || !maps.Equal(got, want) {
		t.Fatalf("step 4: %d kill.contain rows, the owned kill's %v; want 2 and %v", n, got, want)
	}

	// 5. With the owned version kill gone (it would refuse the start), an attached run R4 of v2 starts; an
	// agent kill on the agent ends it under the agent kill's key.
	if _, err = fx.admin.Exec(`DELETE FROM kill_records WHERE id = $1`, owned); err != nil {
		t.Fatal(err)
	}
	r4 := fx.startAttached(t, v2.id, "kc-r4")
	agentKill := kgInsertKill(t, fx.admin, tenantA, "agent", fx.agentID)
	pass()
	if runState(r4) != "cancelled" {
		t.Fatalf("step 5: R4 %s, want cancelled", runState(r4))
	}
	if key := cancelKey(r4); !underPrefix(key, agentKill, r4) {
		t.Fatalf("step 5: R4 cancelled under %q, want a key under %s:", key, kill.ContainmentPrefix(agentKill, r4))
	}
	want = map[string]string{"actor": "service:kill-containment", "approvals_expired": "0", "approval_resumes_failed": "0", "runs_cancelled": "1"}
	if n, got := containRows(tenantA), containRow(agentKill); n != 3 || !maps.Equal(got, want) {
		t.Fatalf("step 5: %d kill.contain rows, the agent kill's %v; want 3 and %v", n, got, want)
	}
}

// TestKillContainmentAtBoot: a boot with kill configured starts the engage consumer; its
// pass/done series exists at 0 from boot (so kill_containment_stalled can fire before any pass
// finishes); passes run (standby while another session holds the pass lock, done once it is free); close
// stops it within 5 s.
func TestKillContainmentAtBoot(t *testing.T) {
	old := processKillRecovery
	processKillRecovery = &killRecoveryGuard{register: func(*kill.Service) error { return nil }}
	t.Cleanup(func() { processKillRecovery = old })
	interval := killContainInterval
	killContainInterval = 100 * time.Millisecond
	t.Cleanup(func() { killContainInterval = interval })

	admin, appDSN, _ := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	addr, password := startValkey(t)
	dir := t.TempDir()
	_, keyPEM := killITKey(t)
	fallback := filepath.Join(dir, "kill-fallback")
	if err := os.MkdirAll(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":           "ci",
		"CONTROL_API_DATABASE_URL_FILE":     writeFile(t, dir, "database-url", appDSN),
		"CONTROL_API_VALKEY_ADDR":           addr,
		"CONTROL_API_VALKEY_PASSWORD_FILE":  writeFile(t, dir, "valkey-password", password),
		"PLATFORM_ENTITLEMENTS_FILE":        writeFile(t, dir, "entitlements.json", `{"agp.tools":"enabled"}`),
		"CONTROL_API_ROLE_MAP_FILE":         writeFile(t, dir, "role-map.json", `{"groups":{"admins":"admin","readers":"reviewer"}}`),
		"CONTROL_API_KILL_SIGNING_KEY_FILE": writeFile(t, dir, "private-key.pem", string(keyPEM)),
		"CONTROL_API_KILL_KEY_ID":           killITKeyID,
		"CONTROL_API_KILL_FALLBACK_DIR":     fallback,
		"CONTROL_API_KILL_TTL_SECONDS":      "3",
	}
	// Another session holds the pass lock from before the boot, so no pass can finish until it is
	// released: the pass/done series seen right after boot is the boot's own.
	holder, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err = holder.Exec(`SELECT pg_advisory_xact_lock($1::int4, $2::int4)`, killHeartbeatLockClass, killContainLockID); err != nil {
		t.Fatal(err)
	}

	b, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatalf("boot with the kill configuration refused: %v", err)
	}
	closeBoot := sync.OnceFunc(b.close)
	t.Cleanup(closeBoot)
	if b.deps.killContain == nil {
		t.Fatal("the engage consumer was not started with kill configured")
	}
	reg := b.deps.metrics.registry
	if v, ok := kcCounter(t, reg, containPass, containDone); !ok || v != 0 {
		t.Fatalf("right after boot the pass/done series is present %v at %v, want present at 0", ok, v)
	}
	await := func(step, result string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			if v, _ := kcCounter(t, reg, containPass, result); v >= 1 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no pass counted %q within 10s", step, result)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	await("lock held", "")
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	await("lock free", containDone)

	closed := make(chan struct{})
	go func() { closeBoot(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not return within 5s")
	}
}
