//go:build integration

package eventsub

// the continuous OCSF audit stream as tenancy_app (and the superuser pool where a step
// names it) against Postgres 18.6, with the local TLS receiver standing in for hooks.example.com.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const streamType = "platform.audit.recorded"

type streamBody struct {
	Format     string               `json:"format"`
	Dataschema string               `json:"dataschema"`
	Records    []archive.OCSFRecord `json:"records"`
}

// streamSub creates an ocsf subscription of tenant through the service and returns its id.
func streamSub(t *testing.T, e *env, tenant, key string) string {
	t.Helper()
	types := []string{streamType}
	sub, err := e.svc.Create(actorCtx(t, tenant, adminID, "admin", key), CreateInput{EventTypes: &types,
		Endpoint: strp(dlEndpoint), SecretRef: strp(dlName), Format: strp(FormatOCSF)})
	if err != nil {
		t.Fatalf("create ocsf subscription: %v", err)
	}
	return sub.ID
}

// appendRows commits n audit rows of tenant in one transaction and returns their ids in chain order.
func appendRows(t *testing.T, tenant string, n int) []string {
	t.Helper()
	ids, err := commitRows(mustFixture(t).app, tenant, n)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// commitRows is appendRows for a goroutine: it reports its failure instead of ending the test.
func commitRows(db *sql.DB, tenant string, n int) ([]string, error) {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return nil, err
	}
	var ids []string
	for i := 0; i < n; i++ {
		e, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenant, Actor: "test", Action: "test.stream.create",
			Resource: "row", Outcome: "success", Payload: []byte(`{"k":"v"}`)})
		if err != nil {
			return nil, err
		}
		ids = append(ids, e.ID)
	}
	return ids, tx.Commit()
}

// rowsAfter is the ids of tenant's audit rows after sequence after, in chain order (superuser pool).
func rowsAfter(t *testing.T, tenant string, after int64) []string {
	t.Helper()
	rows, err := mustFixture(t).admin.Query(`SELECT id::text FROM audit_events WHERE tenant_id = $1 AND sequence > $2 ORDER BY sequence`, tenant, after)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

type cursorRow struct {
	state, reason          string
	start, cursor, batches int64
	events                 int64
	attempts, status       int
	due, held              bool // held: not due for at least the send deadline (10 s)
}

func cursorOf(t *testing.T, tenant, sub string) cursorRow {
	t.Helper()
	var c cursorRow
	if err := mustFixture(t).admin.QueryRow(`SELECT state, reason, start_sequence, cursor_sequence, batches_delivered, events_delivered,
		attempts, last_status, available_at <= now(), available_at > now() + interval '10 seconds' FROM audit_stream_cursors
		WHERE tenant_id = $1 AND subscription_id = $2`, tenant, sub).
		Scan(&c.state, &c.reason, &c.start, &c.cursor, &c.batches, &c.events, &c.attempts, &c.status, &c.due, &c.held); err != nil {
		t.Fatal(err)
	}
	return c
}

// bodies decodes every request the receiver got as a stream body, strictly.
func bodies(t *testing.T, rc *receiver) []streamBody {
	t.Helper()
	var out []streamBody
	for _, r := range rc.got() {
		raw, err := json.Marshal(r.event)
		if err != nil {
			t.Fatal(err)
		}
		var b streamBody
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatalf("body %s: %v", raw, err)
		}
		out = append(out, b)
	}
	return out
}

func uidsOf(bs []streamBody) []string {
	var out []string
	for _, b := range bs {
		for _, r := range b.Records {
			out = append(out, r.Metadata.UID)
		}
	}
	return out
}

func streamCycle(t *testing.T, d Deliverer, tenant string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(tenantCtx(t, tenant), 30*time.Second)
	defer cancel()
	n, err := d.Stream(ctx)
	if err != nil {
		t.Fatalf("stream cycle: %v", err)
	}
	return n
}

func streamTenant(t *testing.T) (string, *env) {
	t.Helper()
	tenant := freshTenants(t, 1)[0]
	seedTenant(t, tenant)
	return tenant, newEnv(t, mustFixture(t).app)
}

// TestStreamCreateStartsAtHead (I1): a new ocsf subscription streams from the head at its creation on, its
// own creation first; a cloudevents subscription has no stream.
func TestStreamCreateStartsAtHead(t *testing.T) {
	tenant, e := streamTenant(t)
	history := appendRows(t, tenant, 3)
	var head int64
	if err := mustFixture(t).admin.QueryRow(`SELECT max(sequence) FROM audit_events WHERE tenant_id = $1`, tenant).Scan(&head); err != nil {
		t.Fatal(err)
	}
	sub := streamSub(t, e, tenant, "i1-create")
	if c := cursorOf(t, tenant, sub); c.start != head || c.cursor != head || c.state != StreamActive {
		t.Fatalf("cursor %+v, want start and cursor at the head %d", c, head)
	}
	later := appendRows(t, tenant, 2)
	rc := newReceiver(t, 200)
	if n := streamCycle(t, deliverer(t, tenant, rc), tenant); n != 1 {
		t.Fatalf("took up %d batches, want 1", n)
	}
	bs := bodies(t, rc)
	uids := uidsOf(bs)
	if len(uids) != 3 || uids[1] != later[0] || uids[2] != later[1] || bs[0].Records[0].API.Operation != actionCreate {
		t.Fatalf("records %v, want the creation then %v", uids, later)
	}
	for _, id := range history {
		if slices.Contains(uids, id) {
			t.Fatalf("history row %s was streamed", id)
		}
	}
	c := cursorOf(t, tenant, sub)
	if c.batches != 1 || c.events != 3 || c.attempts != 0 || c.status != 200 {
		t.Fatalf("cursor after delivery %+v", c)
	}
	status, err := e.svc.Stream(actorCtx(t, tenant, auditorID, "auditor", ""), sub)
	if err != nil || status.CursorSequence != c.cursor || status.NextEventID != "" || status.OldestPendingAt != nil || status.NextAttemptAt == nil {
		t.Fatalf("status %+v %v", status, err)
	}
	ce, err := e.svc.Create(actorCtx(t, tenant, adminID, "admin", "i1-ce"), CreateInput{EventTypes: &[]string{typeKill},
		Endpoint: strp(dlEndpoint), SecretRef: strp(dlName)})
	if err != nil {
		t.Fatal(err)
	}
	var cursors int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM audit_stream_cursors WHERE subscription_id = $1`, ce.ID).Scan(&cursors); err != nil || cursors != 0 {
		t.Fatalf("a cloudevents subscription has %d cursors (%v)", cursors, err)
	}
	if _, err := e.svc.Stream(actorCtx(t, tenant, adminID, "admin", ""), ce.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stream of a cloudevents subscription: %v", err)
	}
}

// TestStreamOrderedBatchesChainLinked (I2): 251 rows go out as three signed batches of 100, 100 and 51 in
// chain order; consecutive records link by hash; the cursor and counts follow.
func TestStreamOrderedBatchesChainLinked(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i2-create")
	start := cursorOf(t, tenant, sub).start
	appendRows(t, tenant, 250)
	rc := newReceiver(t, 200)
	if n := streamCycle(t, deliverer(t, tenant, rc), tenant); n != 3 {
		t.Fatalf("took up %d batches, want 3", n)
	}
	bs := bodies(t, rc)
	if len(bs) != 3 || len(bs[0].Records) != 100 || len(bs[1].Records) != 100 || len(bs[2].Records) != 51 {
		t.Fatalf("batches %d", len(bs))
	}
	for i, r := range rc.got() {
		if !r.valid || r.header.Get("Content-Type") != "application/json" || r.header.Get("User-Agent") != streamUserAgent ||
			bs[i].Format != archive.OCSFStreamFormat || bs[i].Dataschema != archive.OCSFRecordSchema {
			t.Fatalf("request %d: valid %t headers %v body %s %s", i, r.valid, r.header, bs[i].Format, bs[i].Dataschema)
		}
	}
	if !distinctNonces(rc.got()) {
		t.Fatal("a nonce was reused")
	}
	var all []archive.OCSFRecord
	for _, b := range bs {
		all = append(all, b.Records...)
	}
	if got, want := uidsOf(bs), rowsAfter(t, tenant, start); !slices.Equal(got, want) {
		t.Fatalf("streamed %d rows out of order or with a gap; want %d", len(got), len(want))
	}
	for i, r := range all {
		if r.Metadata.TenantUID != tenant || !r.Unmapped.Chain.HashVerified || r.ClassUID != 6003 {
			t.Fatalf("record %d %+v", i, r.Metadata)
		}
		if i > 0 && (r.Unmapped.Chain.PreviousHash != all[i-1].Unmapped.Chain.EventHash || r.Unmapped.Chain.Sequence <= all[i-1].Unmapped.Chain.Sequence) {
			t.Fatalf("record %d does not link to record %d", i, i-1)
		}
	}
	c := cursorOf(t, tenant, sub)
	if c.cursor != all[len(all)-1].Unmapped.Chain.Sequence || c.batches != 3 || c.events != 251 {
		t.Fatalf("cursor %+v", c)
	}
}

// TestStreamRetryKeepsCursor (I3): a retried batch keeps the cursor and is not due before its backoff; the
// same batch goes out again and only then does the cursor move (at least once, in order).
func TestStreamRetryKeepsCursor(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i3-create")
	appendRows(t, tenant, 4)
	rc := newReceiver(t, 503)
	d := deliverer(t, tenant, rc)
	streamCycle(t, d, tenant)
	c := cursorOf(t, tenant, sub)
	if c.cursor != c.start || c.attempts != 1 || c.reason != ReasonReceiverUnavailable || c.status != 503 || c.due || !c.held || c.state != StreamActive {
		t.Fatalf("after a 503 %+v", c)
	}
	if n := streamCycle(t, d, tenant); n != 0 || len(rc.got()) != 1 {
		t.Fatalf("a stream inside its backoff was taken up: %d, %d requests", n, len(rc.got()))
	}
	d.Backoff = func(int) time.Duration { return 0 }
	if _, err := mustFixture(t).admin.Exec(`UPDATE audit_stream_cursors SET available_at = now() WHERE subscription_id = $1`, sub); err != nil {
		t.Fatal(err)
	}
	rc.set(200)
	streamCycle(t, d, tenant)
	bs := bodies(t, rc)
	if len(bs) != 2 || !slices.Equal(uidsOf(bs[:1]), uidsOf(bs[1:])) {
		t.Fatalf("the retried batch differs from the first: %d requests", len(bs))
	}
	if c := cursorOf(t, tenant, sub); c.cursor != bs[1].Records[4].Unmapped.Chain.Sequence || c.attempts != 0 || c.reason != "" {
		t.Fatalf("after the retry %+v", c)
	}
}

// TestStreamHaltsAndResumes (I4): a final refusal halts the stream at its cursor with one dead letter; a
// halted stream sends nothing; a resume sends the parked batch first, the dead letter among later rows.
func TestStreamHaltsAndResumes(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i4-create")
	appendRows(t, tenant, 2)
	rc := newReceiver(t, 400)
	d := deliverer(t, tenant, rc)
	streamCycle(t, d, tenant)
	c := cursorOf(t, tenant, sub)
	if c.state != StreamHalted || c.reason != ReasonReceiverRejected || c.status != 400 || c.cursor != c.start {
		t.Fatalf("after a 400 %+v", c)
	}
	if got := deadLetters(t, tenant); len(got) != 1 || got[0] != ReasonReceiverRejected {
		t.Fatalf("dead letters %v", got)
	}
	var exact int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1
		AND action = 'agp.event_delivery.dead_letter' AND payload_redacted::jsonb - 'reason' - 'event_type' = '{}'::jsonb
		AND payload_redacted->>'event_type' = $2`, tenant, streamType).Scan(&exact); err != nil || exact != 1 {
		t.Fatalf("dead-letter payload is not exactly the reason and the event type: %d %v", exact, err)
	}
	rc.set(200)
	appendRows(t, tenant, 1)
	if _, err := mustFixture(t).admin.Exec(`UPDATE audit_stream_cursors SET available_at = now() WHERE subscription_id = $1`, sub); err != nil {
		t.Fatal(err)
	}
	if n := streamCycle(t, d, tenant); n != 0 || len(rc.got()) != 1 {
		t.Fatalf("a halted stream sent: %d, %d requests", n, len(rc.got()))
	}
	status, err := e.svc.ResumeStream(actorCtx(t, tenant, adminID, "admin", "i4-resume"), sub, "")
	if err != nil || status.State != StreamActive || status.Attempts != 0 || status.Reason != "" || status.HaltedAt != nil || status.CursorSequence != c.start {
		t.Fatalf("resume: %+v %v", status, err)
	}
	streamCycle(t, d, tenant)
	bs := bodies(t, rc)
	if got, want := uidsOf(bs[1:]), rowsAfter(t, tenant, c.start); !slices.Equal(got, want) {
		t.Fatalf("after the resume %d rows, want %d from the parked batch on", len(got), len(want))
	}
	ops := map[string]bool{}
	for _, r := range bs[1].Records {
		ops[r.API.Operation] = true
	}
	if !ops[actionDeadLetter] || !ops[actionStreamResume] {
		t.Fatalf("the dead letter or the resume is not in the stream: %v", ops)
	}
	var was, kind string
	if err := mustFixture(t).admin.QueryRow(`SELECT o.payload->'data'->>'previous_state', o.event_type FROM outbox_events o
		WHERE o.tenant_id = $1 AND o.idempotency_key = 'i4-resume'`, tenant).Scan(&was, &kind); err != nil || was != StreamHalted || kind != eventStreamResumed {
		t.Fatalf("resume event %q %q %v", was, kind, err)
	}
}

// TestStreamCeilingHalts (I5): a batch still failing at the attempt ceiling halts the stream; a stream
// already at the ceiling (its last settle lost) halts at the lease with its last reason and sends nothing.
func TestStreamCeilingHalts(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i5-create")
	rc := newReceiver(t, 503)
	d := deliverer(t, tenant, rc)
	d.MaxAttempts, d.Backoff = 2, func(int) time.Duration { return 0 }
	streamCycle(t, d, tenant)
	streamCycle(t, d, tenant)
	if c := cursorOf(t, tenant, sub); c.state != StreamHalted || c.reason != ReasonReceiverUnavailable || c.attempts != 2 || len(rc.got()) != 2 {
		t.Fatalf("at the ceiling %+v, %d requests", c, len(rc.got()))
	}
	if got := deadLetters(t, tenant); len(got) != 1 || got[0] != ReasonReceiverUnavailable {
		t.Fatalf("dead letters %v", got)
	}
	other, e2 := streamTenant(t)
	sub2 := streamSub(t, e2, other, "i5-other")
	if _, err := mustFixture(t).admin.Exec(`UPDATE audit_stream_cursors SET attempts = 2, reason = 'secret_unavailable' WHERE subscription_id = $1`, sub2); err != nil {
		t.Fatal(err)
	}
	rc2 := newReceiver(t, 200)
	d2 := deliverer(t, other, rc2)
	d2.MaxAttempts = 2
	streamCycle(t, d2, other)
	if c := cursorOf(t, other, sub2); c.state != StreamHalted || c.reason != ReasonSecretUnavailable || len(rc2.got()) != 0 {
		t.Fatalf("lease at the ceiling %+v, %d requests", c, len(rc2.got()))
	}
	if got := deadLetters(t, other); len(got) != 1 || got[0] != ReasonSecretUnavailable {
		t.Fatalf("dead letters %v", got)
	}
}

// TestStreamRefusals (I6): an endpoint the allow-list no longer admits and a redirect halt the stream; a
// missing secret is retried; in none of them is a refused batch sent.
func TestStreamRefusals(t *testing.T) {
	for _, c := range []struct {
		name, key, reason, state string
		status, sent             int
		setup                    func(*Deliverer)
	}{
		{"endpoint refused", "endpoint", ReasonEndpointRefused, StreamHalted, 200, 0, func(d *Deliverer) { d.Egress = allowList(t, false, "other.example.com:443") }},
		{"secret missing", "unresolved", ReasonSecretUnavailable, StreamActive, 200, 0, func(d *Deliverer) { d.Secrets = mapSecrets{} }},
		{"redirect", "redirect", ReasonRedirectRefused, StreamHalted, 302, 1, func(*Deliverer) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant, e := streamTenant(t)
			sub := streamSub(t, e, tenant, "i6-"+c.key)
			rc := newReceiver(t, c.status)
			d := deliverer(t, tenant, rc)
			c.setup(&d)
			streamCycle(t, d, tenant)
			got := cursorOf(t, tenant, sub)
			if got.state != c.state || got.reason != c.reason || got.cursor != got.start || len(rc.got()) != c.sent {
				t.Fatalf("%+v, %d requests", got, len(rc.got()))
			}
		})
	}
}

// TestStreamTenantBoundaries (I7): a cycle bound to one tenant reads and moves only that tenant's stream and
// rows, also on a connection that bypasses RLS; a suspended tenant's stream sends nothing.
func TestStreamTenantBoundaries(t *testing.T) {
	a, ea := streamTenant(t)
	b, eb := streamTenant(t)
	subA := streamSub(t, ea, a, "i7-a")
	subB := streamSub(t, eb, b, "i7-b")
	appendRows(t, a, 3)
	appendRows(t, b, 3)
	rcA, rcB := newReceiver(t, 200), newReceiver(t, 200)
	streamCycle(t, deliverer(t, a, rcA), a)
	if got, want := uidsOf(bodies(t, rcA)), rowsAfter(t, a, cursorOf(t, a, subA).start); !slices.Equal(got, want) {
		t.Fatalf("A received %v, want only its own %v", got, want)
	}
	if c := cursorOf(t, b, subB); c.cursor != c.start || c.attempts != 0 {
		t.Fatalf("A's cycle moved B's stream %+v", c)
	}
	dB := deliverer(t, b, rcB)
	dB.DB = mustFixture(t).admin // the superuser pool: RLS binds nothing, the statements' predicates must
	streamCycle(t, dB, b)
	for _, body := range bodies(t, rcB) {
		for _, r := range body.Records {
			if r.Metadata.TenantUID != b {
				t.Fatalf("B received a record of %s", r.Metadata.TenantUID)
			}
		}
	}
	if got, want := uidsOf(bodies(t, rcB)), rowsAfter(t, b, cursorOf(t, b, subB).start); !slices.Equal(got, want) {
		t.Fatalf("B received %d rows, want %d", len(got), len(want))
	}
	if c := cursorOf(t, a, subA); c.batches != 1 {
		t.Fatalf("B's cycle touched A's stream %+v", c)
	}
	appendRows(t, a, 1)
	if _, err := mustFixture(t).admin.Exec(`UPDATE tenants SET state = 'suspended' WHERE id = $1`, a); err != nil {
		t.Fatal(err)
	}
	if n := streamCycle(t, deliverer(t, a, rcA), a); n != 0 || len(rcA.got()) != 1 {
		t.Fatalf("a suspended tenant's stream sent: %d", n)
	}
}

// TestStreamResumeRules (I8): a rewind moves the cursor back to just before a row of the stream's own
// tenant after its start, never forward past the first undelivered row; replays of a key, other keys, and
// subscriptions that have no live stream.
func TestStreamResumeRules(t *testing.T) {
	tenant, e := streamTenant(t)
	history := appendRows(t, tenant, 1)
	sub := streamSub(t, e, tenant, "i8-create")
	rows := appendRows(t, tenant, 3)
	foreign := appendRows(t, freshTenants(t, 1)[0], 1)
	admin := func(key string) context.Context { return actorCtx(t, tenant, adminID, "admin", key) }
	for _, c := range []struct{ name, key, from string }{
		{"before the start", "i8-a", history[0]}, {"another tenant's row", "i8-b", foreign[0]}, {"past the first undelivered", "i8-c", rows[1]},
		{"one past the first undelivered", "i8-e", rows[0]},
	} {
		if _, err := e.svc.ResumeStream(admin(c.key), sub, c.from); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", c.name, err)
		}
	}
	creation := rowsAfter(t, tenant, cursorOf(t, tenant, sub).start)[0] // the first row not yet delivered
	if status, err := e.svc.ResumeStream(admin("i8-d"), sub, creation); err != nil || status.NextEventID != creation {
		t.Fatalf("a rewind to the first undelivered row: %+v %v", status, err)
	}
	rc := newReceiver(t, 200)
	d := deliverer(t, tenant, rc)
	streamCycle(t, d, tenant)
	before := len(uidsOf(bodies(t, rc)))
	status, err := e.svc.ResumeStream(admin("i8-rewind"), sub, rows[1])
	if err != nil || status.NextEventID != rows[1] {
		t.Fatalf("rewind: %+v %v", status, err)
	}
	again, err := e.svc.ResumeStream(admin("i8-rewind"), sub, rows[1])
	if err != nil || again.CursorSequence != status.CursorSequence {
		t.Fatalf("replay of the key: %+v %v", again, err)
	}
	var resumes int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenant, actionStreamResume).Scan(&resumes); err != nil || resumes != 2 {
		t.Fatalf("resume audit rows %d (%v), want 2 (i8-d and i8-rewind; its replay writes none)", resumes, err)
	}
	if _, err := e.svc.ResumeStream(admin("i8-rewind"), sub, rows[0]); !errors.Is(err, ErrConflict) {
		t.Fatalf("the key with another event: %v", err)
	}
	streamCycle(t, d, tenant)
	resent := uidsOf(bodies(t, rc))[before:]
	if len(resent) < 2 || resent[0] != rows[1] || resent[1] != rows[2] {
		t.Fatalf("after the rewind %v, want %v first", resent, rows[1:])
	}
	ce, err := e.svc.Create(admin("i8-ce"), CreateInput{EventTypes: &[]string{typeKill}, Endpoint: strp(dlEndpoint), SecretRef: strp(dlName)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResumeStream(admin("i8-ce-resume"), ce.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resume of a cloudevents subscription: %v", err)
	}
	if err := e.svc.Delete(admin("i8-delete"), sub); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResumeStream(admin("i8-deleted"), sub, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resume of a deleted subscription: %v", err)
	}
	if s, err := e.svc.Stream(admin(""), sub); err != nil || s.NextAttemptAt != nil {
		t.Fatalf("a deleted subscription's stream stays readable, with no next attempt: %+v %v", s, err)
	}
	appendRows(t, tenant, 1)
	if n := streamCycle(t, d, tenant); n != 0 {
		t.Fatalf("a deleted subscription was streamed: %d", n)
	}
}

// TestStreamSettleAfterResume (I9): an outcome settled after a resume of its stream records nothing.
func TestStreamSettleAfterResume(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i9-create")
	d := deliverer(t, tenant, newReceiver(t, 200))
	b, found, err := d.leaseStream(tenantCtx(t, tenant), tenant, sub)
	if err != nil || !found || b.attempts != 1 {
		t.Fatalf("lease: %+v %t %v", b, found, err)
	}
	if _, err := e.svc.ResumeStream(actorCtx(t, tenant, adminID, "admin", "i9-resume"), sub, ""); err != nil {
		t.Fatal(err)
	}
	ctx := tenantCtx(t, tenant)
	tx, err := mustFixture(t).app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := advanceStream(ctx, tx, sub, b.cursor, b.attempts, b.items[0].Sequence, 1, 200); !errors.Is(err, ErrConflict) {
		t.Fatalf("a settle after the resume: %v, want ErrConflict", err)
	}
	_ = tx.Rollback()
	if c := cursorOf(t, tenant, sub); c.cursor != c.start || c.batches != 0 || c.attempts != 0 {
		t.Fatalf("cursor %+v", c)
	}
}

// TestStreamConcurrentAppendsNoGap (I10): rows committed by concurrent writers while the stream runs are
// all delivered once each, in chain order: a row never becomes visible below a cursor already passed.
func TestStreamConcurrentAppendsNoGap(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i10-create")
	rc := newReceiver(t, 200)
	d := deliverer(t, tenant, rc)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	db := mustFixture(t).app
	for w := 0; w < 4; w++ {
		wg.Go(func() {
			for i := 0; i < 25; i++ {
				if _, err := commitRows(db, tenant, 2); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-time.After(20 * time.Millisecond):
		}
		streamCycle(t, d, tenant)
	}
	close(errs)
	for err := range errs {
		t.Fatalf("a writer failed: %v", err)
	}
	for i := 0; i < 5; i++ {
		streamCycle(t, d, tenant)
	}
	got, want := uidsOf(bodies(t, rc)), rowsAfter(t, tenant, cursorOf(t, tenant, sub).start)
	if len(want) != 201 || !slices.Equal(got, want) {
		t.Fatalf("delivered %d rows, want all %d once in chain order", len(got), len(want))
	}
}

// TestStreamRoutes (I11): the two routes over the handler; the status body's exact keys while rows wait; another
// tenant can neither read nor resume it.
func TestStreamRoutes(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i11-create")
	path := pathSubs + "/" + sub + "/stream"
	rec := e.do(actorCtx(t, tenant, auditorID, "auditor", ""), "GET", path, "")
	if rec.Code != 200 {
		t.Fatalf("GET stream: %d %s", rec.Code, rec.Body.String())
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"attempts", "batches_delivered", "cursor_sequence", "events_delivered", "last_status", "next_attempt_at", "next_event_id",
		"oldest_pending_at", "reason", "start_sequence", "state", "subscription_id", "updated_at"}
	if !slices.Equal(keys, want) {
		t.Fatalf("status keys %v, want %v", keys, want)
	}
	rec = e.do(actorCtx(t, tenant, adminID, "admin", "i11-resume"), "POST", path+"/resume", "")
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST resume: %d %s", rec.Code, rec.Body.String())
	}
	other := freshTenants(t, 1)[0]
	if rec = e.do(actorCtx(t, other, adminID, "admin", ""), "GET", path, ""); rec.Code != 404 {
		t.Fatalf("another tenant's GET: %d", rec.Code)
	}
	// The one write route, as another tenant's administrator: on tenancy_app and on the superuser pool,
	// where only the statements' tenant predicates bind.
	before := cursorOf(t, tenant, sub)
	victim := rowsAfter(t, tenant, before.start)[0]
	su := newEnv(t, mustFixture(t).admin)
	for i, c := range []struct {
		en    *env
		query string
	}{{e, ""}, {e, "?from_event=" + victim}, {su, ""}, {su, "?from_event=" + victim}} {
		if rec = c.en.do(actorCtx(t, other, adminID, "admin", "i11-cross-"+string(rune('a'+i))), "POST", path+"/resume"+c.query, ""); rec.Code != 404 {
			t.Fatalf("another tenant's resume %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if c := cursorOf(t, tenant, sub); c != before {
		t.Fatalf("another tenant's resume moved the stream: %+v, was %+v", c, before)
	}
	var resumes int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id IN ($1, $2) AND action = $3`,
		tenant, other, actionStreamResume).Scan(&resumes); err != nil || resumes != 1 {
		t.Fatalf("resume audit rows %d (%v), want 1 (i11-resume only)", resumes, err)
	}
}

// TestStreamRefusedAgainAfterResume (I12): a batch the receiver still refuses after a resume halts the
// stream again at the same cursor with a second dead letter; the resume resends it and skips nothing.
func TestStreamRefusedAgainAfterResume(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i12-create")
	rc := newReceiver(t, 400)
	d := deliverer(t, tenant, rc)
	streamCycle(t, d, tenant)
	first := cursorOf(t, tenant, sub)
	if _, err := e.svc.ResumeStream(actorCtx(t, tenant, adminID, "admin", "i12-resume"), sub, ""); err != nil {
		t.Fatal(err)
	}
	streamCycle(t, d, tenant)
	c, bs := cursorOf(t, tenant, sub), bodies(t, rc)
	if first.state != StreamHalted || c.state != StreamHalted || c.cursor != c.start || c.batches != 0 || len(bs) != 2 {
		t.Fatalf("after a refused resume %+v (first %+v), %d requests", c, first, len(bs))
	}
	if again := uidsOf(bs[1:]); len(again) < 3 || again[0] != uidsOf(bs[:1])[0] {
		t.Fatalf("the resent batch %v does not start at the refused row", again)
	}
	if got := deadLetters(t, tenant); len(got) != 2 || got[0] != ReasonReceiverRejected || got[1] != ReasonReceiverRejected {
		t.Fatalf("dead letters %v", got)
	}
}

// TestStreamByteBoundSplitsBatch (I13): rows whose records exceed maxStreamBody together go out in two
// bodies, each within the bound, and the cursor moves only past the rows a delivered body held.
func TestStreamByteBoundSplitsBatch(t *testing.T) {
	tenant, e := streamTenant(t)
	sub := streamSub(t, e, tenant, "i13-create")
	start := cursorOf(t, tenant, sub).start
	payload := []byte(`{"note":"` + strings.Repeat("x", 12000) + `"}`)
	inTx(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		for i := 0; i < 98; i++ {
			if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenant, Actor: "test",
				Action: "test.stream.create", Resource: "row", Outcome: "success", Payload: payload}); err != nil {
				return err
			}
		}
		return nil
	})
	rc := newReceiver(t, 200)
	if n := streamCycle(t, deliverer(t, tenant, rc), tenant); n != 2 {
		t.Fatalf("took up %d batches, want 2", n)
	}
	bs := bodies(t, rc)
	if len(bs) != 2 || len(bs[0].Records) >= 99 || len(bs[0].Records)+len(bs[1].Records) != 99 {
		t.Fatalf("%d bodies", len(bs))
	}
	if got, want := uidsOf(bs), rowsAfter(t, tenant, start); !slices.Equal(got, want) {
		t.Fatalf("streamed %d rows with a gap; want %d", len(got), len(want))
	}
	if c := cursorOf(t, tenant, sub); c.batches != 2 || c.events != 99 {
		t.Fatalf("cursor %+v", c)
	}
}
