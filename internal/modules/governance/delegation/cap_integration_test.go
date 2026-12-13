//go:build integration

package delegation

// governance 0052 caps the grants of one (grantor, grantee) pair that can be live at one instant
// at shared.MaxLiveGrantsPerPair, the gateway's window, against Postgres 18.6 as tenancy_app.

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// capInsert inserts n grants from grantor to grantee in tenant, in state, all in the [notBefore, expires) window, in
// one statement. With bind it runs as tenancy_app bound to tenant; without, db is the owner role (RLS bypassed).
func capInsert(t *testing.T, db *sql.DB, bind bool, tenant, grantor, grantee, sponsor, state string, n int, notBefore, expires time.Time) error {
	t.Helper()
	ctx := context.Background()
	if bind {
		ctx = boundCtx(t, tenant)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if bind {
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities,
		environments, not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, revoked_at, idempotency_key)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, '{github.pr.merge}', '{staging}', $4, $5, 1, $6::uuid, $7::text, now(),
			CASE WHEN $7::text = 'revoked' THEN now() END, format('cap-%s-%s-%s', $3::text, gen_random_uuid(), n)
		FROM generate_series(1, $8::int) AS n`, tenant, grantor, grantee, notBefore, expires, sponsor, state, n); err != nil {
		return err
	}
	return tx.Commit()
}

// TestDelegationLiveGrantCap: a pair holds at most shared.MaxLiveGrantsPerPair grants that can be live at one
// instant. The next create is 429 RESOURCE_EXHAUSTED and writes nothing; expired and revoked grants never count; a grant
// not yet valid counts when its window meets the new one, and not when it starts as the new one ends; another pair,
// another grantor and another tenant are unaffected; and a create racing the pair's last place waits for it.
func TestDelegationLiveGrantCap(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t, "alice-agent-tool.json")
	e := newEnv(t, fx.app, true)
	svc := NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithIDs(types.NewUUIDv7), WithClock(time.Now),
		WithSponsors(e.sponsors))
	h := NewHandler(svc)
	const (
		capFull    = "01999999-0000-7000-8000-0000000c0a01"
		capOther   = "01999999-0000-7000-8000-0000000c0a02"
		capExpired = "01999999-0000-7000-8000-0000000c0a03"
		capFuture  = "01999999-0000-7000-8000-0000000c0a04"
		capRaced   = "01999999-0000-7000-8000-0000000c0a05"
	)
	limit := shared.MaxLiveGrantsPerPair
	now := time.Now().UTC().Truncate(time.Second)
	create := func(grantee, key string, notBefore *time.Time, expires time.Time) *httptest.ResponseRecorder {
		body := map[string]any{"grantor_principal_id": s.Alice, "grantee_principal_id": grantee, "capabilities": []string{"github.pr.merge"},
			"environments": []string{"staging"}, "expires_at": expires, "sponsor_principal_id": s.Sponsor}
		if notBefore != nil {
			body["not_before"] = *notBefore
		}
		return serve(t, h, actorCtx(t, tenantA, s.Alice, "operator", key), http.MethodPost, "/v1/delegations", body)
	}
	pile := func(grantee, state string, n int, notBefore, expires time.Time) {
		t.Helper()
		if err := capInsert(t, fx.app, true, tenantA, s.Alice, grantee, s.Sponsor, state, n, notBefore, expires); err != nil {
			t.Fatalf("seed %d %s grants for %s: %v", n, state, grantee, err)
		}
	}
	created := func(rec *httptest.ResponseRecorder, what string) View {
		t.Helper()
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status %d %s, want 201", what, rec.Code, rec.Body.String())
		}
		return decodeView(t, rec)
	}
	refused := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED"`) ||
			!strings.Contains(rec.Body.String(), `"message":"delegation limit reached"`) {
			t.Fatalf("%s: status %d %s, want 429 RESOURCE_EXHAUSTED delegation limit reached", what, rec.Code, rec.Body.String())
		}
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The pair's last place, then one too many: refused before any row, audit row or event is written.
	pile(capFull, "active", limit-1, now.Add(-time.Hour), now.Add(time.Hour))
	last := created(create(capFull, "cap-full-last", nil, now.Add(time.Hour)), "the pair's last live place")
	refused(create(capFull, "cap-full-over", nil, now.Add(time.Hour)), "one grant past the cap")
	if rows, events := count(`SELECT count(*) FROM delegations WHERE grantor_principal_id = $1 AND grantee_principal_id = $2`, s.Alice, capFull),
		count(`SELECT count(*) FROM outbox_events WHERE idempotency_key = 'cap-full-over'`); rows != limit || events != 0 {
		t.Fatalf("after the refusal: %d grants and %d events, want %d and 0", rows, events, limit)
	}
	// A revoked grant frees its place.
	if rec := serve(t, h, actorCtx(t, tenantA, s.Alice, "operator", "cap-full-revoke"), http.MethodPost, "/v1/delegations/"+last.ID+"/revoke", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke: status %d %s", rec.Code, rec.Body.String())
	}
	created(create(capFull, "cap-full-after-revoke", nil, now.Add(time.Hour)), "a create after a revoke")
	// Another pair of the same grantor, another grantor of the same grantee, and the same pair in another tenant
	// (written by the owner role, which RLS does not confine) are not counted against the full pair.
	created(create(capOther, "cap-other", nil, now.Add(time.Hour)), "another pair of the same grantor")
	if err := capInsert(t, fx.app, true, tenantA, operator, capFull, s.Sponsor, "active", 1, now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("another grantor of the same grantee: %v", err)
	}
	if err := capInsert(t, fx.admin, false, tenantB, s.Alice, capFull, s.Sponsor, "active", 1, now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("the same pair in another tenant: %v", err)
	}

	// Expired grants (even inside a backdated window) and revoked grants still in their window never count.
	pile(capExpired, "active", limit, now.Add(-3*time.Hour), now.Add(-time.Hour))
	pile(capExpired, "revoked", limit, now.Add(-time.Hour), now.Add(time.Hour))
	backdated := now.Add(-2 * time.Hour)
	created(create(capExpired, "cap-expired", &backdated, now.Add(time.Hour)), "a pair of expired and revoked grants")

	// Grants not yet valid count when their window meets the new one, and not when they start as it ends.
	pile(capFuture, "active", limit, now.Add(time.Hour), now.Add(2*time.Hour))
	refused(create(capFuture, "cap-future-overlap", nil, now.Add(90*time.Minute)), "a grant overlapping grants not yet valid")
	created(create(capFuture, "cap-future-adjacent", nil, now.Add(time.Hour)), "a grant ending as the grants not yet valid start")

	// The race for the last place: while another transaction holds it, uncommitted, a create waits for the pair's lock,
	// then is refused.
	pile(capRaced, "active", limit-1, now.Add(-time.Hour), now.Add(time.Hour))
	ctx := boundCtx(t, tenantA)
	holder, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if err = tenancy.BindTx(ctx, holder); err != nil {
		t.Fatal(err)
	}
	if _, err = holder.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities,
		environments, not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
		VALUES (gen_random_uuid(), $1, $2, $3, '{github.pr.merge}', '{staging}', $4, $5, 1, $6, now(), 'cap-raced-holder')`,
		tenantA, s.Alice, capRaced, now.Add(-time.Hour), now.Add(time.Hour), s.Sponsor); err != nil {
		t.Fatalf("the holder's insert: %v", err)
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- create(capRaced, "cap-raced", nil, now.Add(time.Hour)) }()
	deadline := time.Now().Add(30 * time.Second)
	for waiting := 0; waiting == 0; {
		select {
		case rec := <-result:
			t.Fatalf("the racing create did not wait for the pair's lock: status %d %s", rec.Code, rec.Body.String())
		default:
		}
		waiting = count(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND wait_event = 'advisory' AND query LIKE 'INSERT INTO delegations%'`)
		if waiting == 0 && time.Now().After(deadline) {
			t.Fatal("the racing create never waited for the pair's lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	refused(<-result, "the create that lost the race for the last place")
	// A grant that starts as a full pair's live grants end (a rotation issued ahead) does not meet them.
	next := now.Add(time.Hour)
	created(create(capFull, "cap-full-next", &next, now.Add(2*time.Hour)), "a grant starting as the pair's live grants end")
}
