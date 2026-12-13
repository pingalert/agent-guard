//go:build integration

package kill

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"
	"time"
)

// TestLiveKillsAndContainmentRecord: LiveKills reads exactly the bound tenant's live kills
// (an expired or a re-enabled kill is not live, another tenant's kill is never read), and
// RecordContainment writes one kill.contain audit row in the kill's own tenant, its payload strings only
// with no raw id, and nothing for an empty containment.
func TestLiveKillsAndContainmentRecord(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	f.seedTenant(t, tenantB)
	r := recoveryAt{t: t, f: f, start: time.Now().UTC().Truncate(time.Microsecond)}
	at := r.start.Add(5 * time.Minute)
	ids := func(records []KillRecord) []string {
		out := []string{}
		for _, k := range records {
			out = append(out, k.ID)
		}
		slices.Sort(out)
		return out
	}
	sorted := func(in ...string) []string {
		slices.Sort(in)
		return in
	}

	// 1. In tenant A a live agent kill X, an agent kill Y expiring two minutes after the start and an
	// agent kill Z acknowledged and re-enabled; in tenant B a tenant kill.
	expires := r.start.Add(2 * time.Minute)
	x := r.engage(0, tenantA, "contain-kill-x", "agent", mustID(t), nil)
	y := r.engage(0, tenantA, "contain-kill-y", "agent", mustID(t), &expires)
	z := r.engage(0, tenantA, "contain-kill-z", "agent", mustID(t), nil)
	r.mustAck(30*time.Second, tenantA, "contain-kill-z-ack", z.ID)
	r.mustReenable(time.Minute, tenantA, "contain-kill-z-reenable", z)
	b := r.engage(0, tenantB, "contain-kill-b", "tenant", tenantB, nil)

	// 2. Tenant A's live kills at at: exactly X; before Y's expiry, X and Y.
	got, err := LiveKills(boundTo(t, tenantA), f.pg.app, at)
	if err != nil || !slices.Equal(ids(got), []string{x.ID}) {
		t.Fatalf("step 2: LiveKills(A, at) = %v %v, want exactly X %s", ids(got), err, x.ID)
	}
	got, err = LiveKills(boundTo(t, tenantA), f.pg.app, r.start.Add(time.Minute))
	if err != nil || !slices.Equal(ids(got), sorted(x.ID, y.ID)) {
		t.Fatalf("step 2: LiveKills(A, before Y's expiry) = %v %v, want X and Y", ids(got), err)
	}

	// 3. Tenant B's live kills: exactly its tenant kill.
	got, err = LiveKills(boundTo(t, tenantB), f.pg.app, at)
	if err != nil || !slices.Equal(ids(got), []string{b.ID}) {
		t.Fatalf("step 3: LiveKills(B) = %v %v, want exactly %s", ids(got), err, b.ID)
	}

	// 4. One kill.contain row for X in tenant A, its payload strings with no raw id; none in tenant B.
	if err = RecordContainment(boundTo(t, tenantA), f.pg.app, x, Containment{ApprovalsExpired: 1, RunsCancelled: 2}, at); err != nil {
		t.Fatalf("step 4: RecordContainment = %v", err)
	}
	countContain := func(tenant string) int {
		t.Helper()
		var n int
		if err := f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'kill.contain'`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countContain(tenantA); n != 1 {
		t.Fatalf("step 4: tenant A has %d kill.contain rows, want 1", n)
	}
	var resource, actor, outcome, raw string
	if err = f.pg.admin.QueryRow(`SELECT resource, actor, outcome, payload_redacted::text FROM audit_events
		WHERE tenant_id = $1::uuid AND action = 'kill.contain'`, tenantA).Scan(&resource, &actor, &outcome, &raw); err != nil {
		t.Fatal(err)
	}
	if resource != "kill" || actor != "service:kill-containment" || outcome != "success" {
		t.Fatalf("step 4: row resource %q actor %q outcome %q", resource, actor, outcome)
	}
	var payload map[string]any
	if err = json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("step 4: payload %s: %v", raw, err)
	}
	want := map[string]string{"scope": "agent", "kill_id_sha256": IDDigest(x.ID), "approvals_expired": "1",
		"approval_resumes_failed": "0", "runs_cancelled": "2"}
	for k, v := range want {
		if payload[k] != v {
			t.Fatalf("step 4: payload %s = %v, want %q (payload %s)", k, payload[k], v, raw)
		}
	}
	if s, ok := payload["scope_id_sha256"].(string); !ok || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) {
		t.Fatalf("step 4: scope_id_sha256 = %v, want 64 hex", payload["scope_id_sha256"])
	}
	uuid := regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	for k, v := range payload {
		if s, ok := v.(string); !ok || uuid.MatchString(s) {
			t.Fatalf("step 4: payload %s = %v is not a string without an id", k, v)
		}
	}
	if n := countContain(tenantB); n != 0 {
		t.Fatalf("step 4: tenant B has %d kill.contain rows, want 0", n)
	}

	// 5. An empty containment writes no row.
	if err = RecordContainment(boundTo(t, tenantA), f.pg.app, x, Containment{}, at); err != nil {
		t.Fatalf("step 5: empty RecordContainment = %v", err)
	}
	if n := countContain(tenantA); n != 1 {
		t.Fatalf("step 5: tenant A has %d kill.contain rows after an empty containment, want 1", n)
	}
}
