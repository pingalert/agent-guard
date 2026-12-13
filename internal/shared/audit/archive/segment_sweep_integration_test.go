//go:build integration

package archive

// the segment sweep against Postgres 18.6 and a fake store, as the audit_archive_app login.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

func (e fleetEnv) segmentCount(t *testing.T, tenant string) int {
	t.Helper()
	return count(t, e.admin, "SELECT count(*) FROM audit_archive_segments WHERE tenant_id = $1", tenant)
}

func (e fleetEnv) cursorRows(t *testing.T, tenant string) int {
	t.Helper()
	return count(t, e.admin, "SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND resource = 'audit_archive'", tenant, ActionRetentionSweep)
}

// foreignSweepRow appends a retention_sweep/swept row of another resource (the daily trail sweep writes them) that
// carries a through_index, as a row the segment-sweep cursor must never read.
func (e fleetEnv) foreignSweepRow(t *testing.T, tenant string, through int64) {
	t.Helper()
	ctx := tenantCtx(t, tenant, "", "")
	tx, err := e.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	ev := audit.Event{TenantID: tenant, OccurredAt: time.Now().UTC(), Actor: actorName(tenant, ArchivePrincipalID), Action: ActionRetentionSweep,
		Resource: "agent_trail", Outcome: "swept", PolicyBundle: rbac.BundleID(), Payload: stringPayload(map[string]string{"through_index": fmt.Sprint(through)})}
	if err := appendAuditAndEvent(ctx, tx, ev, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (e fleetEnv) objectsOf(store *memoryStore, tenant string) int {
	n := 0
	for key := range store.objects {
		if len(key) > len("tenants/"+tenant+"/") && key[:len("tenants/"+tenant+"/")] == "tenants/"+tenant+"/" {
			n++
		}
	}
	return n
}

func (e fleetEnv) hold(t *testing.T, tenant string, held bool) {
	t.Helper()
	if held {
		if _, err := e.admin.Exec(`UPDATE tenants SET legal_hold = true, legal_hold_reason = 'litigation', legal_hold_at = now(), legal_hold_actor_id = $2 WHERE id = $1`, tenant, e.f.PrincipalID); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := e.admin.Exec(`UPDATE tenants SET legal_hold = false, legal_hold_reason = '' WHERE id = $1`, tenant); err != nil {
		t.Fatal(err)
	}
}

func (e fleetEnv) sweepRunner(store *sweepStore, at time.Time, max int) *FleetRunner {
	r := e.runner(store)
	r.Now = func() time.Time { return at }
	r.SegmentSweepMax = max
	return r
}

func TestFleetSegmentSweep(t *testing.T) {
	e := fleetSetup(t)
	store := &sweepStore{memoryStore: e.store, locked: map[string]bool{}}
	if _, got := e.run(t, e.runner(store), FleetExport); got[e.a].Outcome != FleetOK {
		t.Fatalf("export = %+v", got)
	}
	nA, nB := e.segmentCount(t, e.a), e.segmentCount(t, e.b)
	if nA < 3 || nB < 1 {
		t.Fatalf("segments A %d B %d, want at least 3 and 1", nA, nB)
	}
	objects := len(store.objects)
	// Inside the 365 days nothing goes.
	report, got := e.run(t, e.sweepRunner(store, time.Now().UTC().Add(364*day), 0), FleetSegmentSweep)
	if report.ExitCode() != 0 || got[e.a].Deleted != 0 || len(store.objects) != objects || e.cursorRows(t, e.a) != 0 {
		t.Fatalf("early sweep deleted: %+v objects %d/%d rows %d", got[e.a], len(store.objects), objects, e.cursorRows(t, e.a))
	}
	late := time.Now().UTC().Add(366 * day)
	// A legal hold blocks every deletion; the other tenants are swept whole.
	e.hold(t, e.a, true)
	report, got = e.run(t, e.sweepRunner(store, late, 0), FleetSegmentSweep)
	if report.ExitCode() != 0 || got[e.a].Outcome != FleetHeld || e.objectsOf(e.store, e.a) != nA {
		t.Fatalf("held sweep: %+v exit %d A objects %d want %d", got[e.a], report.ExitCode(), e.objectsOf(e.store, e.a), nA)
	}
	if o := got[e.b]; o.Outcome != FleetOK || o.Deleted != int64(nB) || e.objectsOf(e.store, e.b) != 0 || e.cursorRows(t, e.b) != 1 {
		t.Fatalf("B sweep = %+v objects %d rows %d, want ok with %d deleted", o, e.objectsOf(e.store, e.b), e.cursorRows(t, e.b), nB)
	}
	// Idempotent: a second run deletes nothing and writes no row.
	_, got = e.run(t, e.sweepRunner(store, late, 0), FleetSegmentSweep)
	if got[e.b].Deleted != 0 || got[e.b].Outcome != FleetOK || e.cursorRows(t, e.b) != 1 {
		t.Fatalf("B second sweep = %+v rows %d", got[e.b], e.cursorRows(t, e.b))
	}
	// Bounded: one segment per run, through the cursor.
	e.hold(t, e.a, false)
	// A retention_sweep row of another resource, with a high through_index, is no cursor.
	e.foreignSweepRow(t, e.a, 1<<40)
	for i := 1; i <= nA; i++ {
		_, got = e.run(t, e.sweepRunner(store, late, 1), FleetSegmentSweep)
		if got[e.a].Deleted != 1 || e.objectsOf(e.store, e.a) != nA-i || e.cursorRows(t, e.a) != i {
			t.Fatalf("run %d: A %+v objects %d rows %d", i, got[e.a], e.objectsOf(e.store, e.a), e.cursorRows(t, e.a))
		}
	}
	_, got = e.run(t, e.sweepRunner(store, late, 1), FleetSegmentSweep)
	if got[e.a].Deleted != 0 || e.cursorRows(t, e.a) != nA {
		t.Fatalf("run after the last: %+v rows %d", got[e.a], e.cursorRows(t, e.a))
	}
	// The index rows stay, and verify reads the swept archive as expired, not broken.
	if e.segmentCount(t, e.a) != nA {
		t.Fatalf("index rows changed: %d", e.segmentCount(t, e.a))
	}
	ctx, err := tenancy.WithTenant(context.Background(), e.a)
	if err != nil {
		t.Fatal(err)
	}
	ctx = audit.WithVerifiedIdentity(ctx, ArchiveRole, ArchivePrincipalID)
	result, err := (Verifier{Index: PostgresSegmentIndex{DB: e.job}, Store: store, Now: fixedNow(late), Swept: SweptThrough(e.job)}).Verify(ctx, e.a, time.Now().UTC().Add(-400*day), late.Add(day))
	if err != nil || !result.OK || result.Expired != nA {
		t.Fatalf("verify after the sweep = %+v: %v, want ok with %d expired", result, err, nA)
	}
	// The cursor is the highest through_index recorded, not the newest row: a lower one recorded later (a restart
	// after an unreadable cursor) leaves verify reading the earlier, higher cursor.
	high, err := SweptThrough(e.job)(ctx)
	if err != nil || high < 1 {
		t.Fatalf("cursor after the sweep = %d: %v, want the last segment index", high, err)
	}
	if err := (&SegmentSweeper{DB: e.job}).recordCursor(ctx, e.a, ArchivePrincipalID, late, SegmentSweepResult{Through: 0, Deleted: 1}); err != nil {
		t.Fatal(err)
	}
	if got, err := SweptThrough(e.job)(ctx); err != nil || got != high {
		t.Fatalf("cursor after a lower row was recorded later = %d: %v, want the highest %d", got, err, high)
	}
}

func TestFleetSegmentSweepLockedAndFailed(t *testing.T) {
	e := fleetSetup(t)
	store := &sweepStore{memoryStore: e.store, locked: map[string]bool{}}
	e.run(t, e.runner(store), FleetExport)
	nA := e.segmentCount(t, e.a)
	if nA < 4 {
		t.Fatalf("A has %d segments, want at least 4", nA)
	}
	late := time.Now().UTC().Add(366 * day)
	key1, key2 := e.segmentKey(t, e.a, 1), e.segmentKey(t, e.a, 2)
	store.locked[key1] = true
	report, got := e.run(t, e.sweepRunner(store, late, 0), FleetSegmentSweep)
	if o := got[e.a]; o.Outcome != FleetLocked || o.Deleted != 1 || report.ExitCode() != 0 || e.cursorRows(t, e.a) != 1 || e.objectsOf(e.store, e.a) != nA-1 {
		t.Fatalf("locked sweep: %+v exit %d rows %d objects %d", o, report.ExitCode(), e.cursorRows(t, e.a), e.objectsOf(e.store, e.a))
	}
	// A refusal repeats once per run, not once per segment, and writes nothing.
	store.calls = nil
	_, got = e.run(t, e.sweepRunner(store, late, 0), FleetSegmentSweep)
	if o := got[e.a]; o.Outcome != FleetLocked || o.Deleted != 0 || e.cursorRows(t, e.a) != 1 || len(callsOf(store, e.a)) != 1 {
		t.Fatalf("second locked sweep: %+v rows %d calls %v", o, e.cursorRows(t, e.a), callsOf(store, e.a))
	}
	// An object gone past its retain_until but beyond the sweep's record (a lifecycle rule, a held tenant, another
	// party) is not expired: verify breaks there.
	store.mu.Lock()
	delete(store.objects, key2)
	store.mu.Unlock()
	ctx, err := tenancy.WithTenant(context.Background(), e.a)
	if err != nil {
		t.Fatal(err)
	}
	ctx = audit.WithVerifiedIdentity(ctx, ArchiveRole, ArchivePrincipalID)
	result, err := (Verifier{Index: PostgresSegmentIndex{DB: e.job}, Store: store, Now: fixedNow(late), Swept: SweptThrough(e.job)}).Verify(ctx, e.a, time.Now().UTC().Add(-400*day), late.Add(day))
	if err != nil || result.OK || result.Expired != 1 || result.BrokenAt != "segment:2" || result.Reason != "missing segment object" {
		t.Fatalf("verify of a removal the sweep did not record = %+v: %v, want 1 expired and broken at segment:2", result, err)
	}
	delete(store.locked, key1)
	store.failOn = key2
	report, got = e.run(t, e.sweepRunner(store, late, 0), FleetSegmentSweep)
	if o := got[e.a]; o.Outcome != FleetFailed || o.Reason != "unavailable" || o.Deleted != 1 || report.ExitCode() != 1 || e.cursorRows(t, e.a) != 2 {
		t.Fatalf("failed sweep: %+v exit %d rows %d, want failed with the deleted segment recorded", o, report.ExitCode(), e.cursorRows(t, e.a))
	}
	store.failOn = ""
	_, got = e.run(t, e.sweepRunner(store, late, 0), FleetSegmentSweep)
	if o := got[e.a]; o.Outcome != FleetOK || o.Deleted != int64(nA-2) || e.objectsOf(e.store, e.a) != 0 {
		t.Fatalf("recovery sweep: %+v objects %d", o, e.objectsOf(e.store, e.a))
	}
}

func callsOf(s *sweepStore, tenant string) []string {
	var out []string
	for _, c := range s.calls {
		if len(c) > len("tenants/"+tenant+"/") && c[:len("tenants/"+tenant+"/")] == "tenants/"+tenant+"/" {
			out = append(out, c)
		}
	}
	return out
}

// TestMinIONoObjectLockAndSegmentDelete: the source-built MinIO fixture is the local S3-compatible store. Its bucket
// (created without Object Lock) answers not_configured, so objectLockRequired false is the only way to run on it;
// DeleteAllVersions removes a stored segment and is a no-op for an absent key.
func TestMinIONoObjectLockAndSegmentDelete(t *testing.T) {
	store, _ := minioStore(t)
	if _, err := store.ObjectLockConfiguration(); !errors.Is(err, object.ErrObjectLockNotConfigured) {
		t.Fatalf("ObjectLockConfiguration on a bucket without Object Lock = %v, want ErrObjectLockNotConfigured", err)
	}
	var le *LockError
	if err := CheckObjectLock(store, ClassAuditEvents); !errors.As(err, &le) || le.Reason != "not_configured" {
		t.Fatalf("CheckObjectLock = %v, want not_configured", err)
	}
	if err := EnforceObjectLock(store, ClassAuditEvents, false, io.Discard); err != nil {
		t.Fatalf("not required = %v, want nil", err)
	}
	body := []byte("segment-body")
	sum := sha256.Sum256(body)
	ref := object.ObjectRef{TenantID: fleetTenantB, Key: "audit-archive/2025/11/000000000000-00000000000000000001.json", SHA256: hex.EncodeToString(sum[:]), Encryption: "AES256"}
	if err := store.Put(ref, body); err != nil {
		t.Fatal(err)
	}
	key := "tenants/" + fleetTenantB + "/" + ref.Key
	if err := store.DeleteAllVersions(fleetTenantB, key); err != nil {
		t.Fatalf("DeleteAllVersions = %v", err)
	}
	if _, _, err := store.Get(fleetTenantB, key); !errors.Is(err, object.ErrNotFound) {
		t.Fatalf("Get after the delete = %v, want ErrNotFound", err)
	}
	if err := store.DeleteAllVersions(fleetTenantB, key); err != nil {
		t.Fatalf("DeleteAllVersions of an absent key = %v, want nil", err)
	}
}
