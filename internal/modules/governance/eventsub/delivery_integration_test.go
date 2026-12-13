//go:build integration

package eventsub

// fan-out, signed delivery, retry and the dead letter, refusals, tenant isolation and
// lifecycle, and the deliveries and replay routes, as tenancy_app against Postgres 18.6, with a local TLS
// receiver standing in for hooks.example.com.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	dlKey      = "placeholder-delivery-key"
	dlName     = "hooks-signing"
	dlEndpoint = "https://hooks.example.com/ent/events"
)

// receiver is the local TLS receiver: it verifies each signature with dlKey and refuses a nonce it has
// already seen (401 for either), then answers status, or the status set for the request's path (302 is a
// redirect).
type receiver struct {
	mu       sync.Mutex
	status   int
	paths    map[string]int
	nonces   map[string]bool
	requests []received
	server   *httptest.Server
}

type received struct {
	path   string
	header http.Header
	event  map[string]any
	valid  bool
}

func newReceiver(t *testing.T, status int) *receiver {
	t.Helper()
	rc := &receiver{status: status, paths: map[string]int{}, nonces: map[string]bool{}}
	rc.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var event map[string]any
		_ = json.Unmarshal(body, &event)
		rc.mu.Lock()
		valid := archive.VerifySignature([]byte(dlKey), r.Header, body, time.Now(), time.Minute, func(nonce string) bool {
			seen := rc.nonces[nonce]
			rc.nonces[nonce] = true
			return seen
		}) == nil
		rc.requests = append(rc.requests, received{path: r.URL.Path, header: r.Header.Clone(), event: event, valid: valid})
		status := rc.status
		if s, ok := rc.paths[r.URL.Path]; ok {
			status = s
		}
		rc.mu.Unlock()
		if !valid {
			status = http.StatusUnauthorized
		}
		if status == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", status)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(rc.server.Close)
	return rc
}

func (rc *receiver) got() []received {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]received(nil), rc.requests...)
}

// set changes the status the receiver answers.
func (rc *receiver) set(status int) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.status = status
}

// distinctNonces reports whether no two requests carried the same X-Ent-Nonce.
func distinctNonces(reqs []received) bool {
	seen := map[string]bool{}
	for _, r := range reqs {
		nonce := r.header.Get(archive.HeaderNonce)
		if seen[nonce] {
			return false
		}
		seen[nonce] = true
	}
	return true
}

// client dials the receiver for hooks.example.com and trusts its certificate.
func (rc *receiver) client() *http.Client {
	transport := rc.server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, rc.server.Listener.Addr().String())
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

// seedTenant inserts an active tenant row (the claim delivers only for an active tenant).
func seedTenant(t *testing.T, tenant string) {
	t.Helper()
	fx := mustFixture(t)
	org, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'org', $2)`, org, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, 'dl', 'active', $1)`, tenant, org); err != nil {
		t.Fatal(err)
	}
}

func tenantCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// inTx runs fn in a tenancy_app transaction bound to tenant and commits it.
func inTx(t *testing.T, tenant string, fn func(context.Context, *sql.Tx) error) {
	t.Helper()
	ctx := tenantCtx(t, tenant)
	tx, err := mustFixture(t).app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := fn(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// subscribe stores an active subscription of tenant to dlEndpoint, created at created.
func subscribe(t *testing.T, tenant string, created time.Time, eventTypes ...string) string {
	t.Helper()
	return subscribeTo(t, tenant, dlEndpoint, created, eventTypes...)
}

// subscribeTo stores an active subscription of tenant to endpoint, created at created.
func subscribeTo(t *testing.T, tenant, endpoint string, created time.Time, eventTypes ...string) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := SecretRef(tenant, dlName)
	inTx(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		return insertSubscription(ctx, tx, tenant, Subscription{ID: id, EventTypes: eventTypes, Endpoint: endpoint,
			SecretRef: ref, Format: FormatCloudEvents, CreatedBy: adminID, CreatedAt: created.UTC().Truncate(time.Microsecond)})
	})
	return id
}

func unsubscribe(t *testing.T, tenant, id string) {
	t.Helper()
	inTx(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := deleteSubscription(ctx, tx, id, time.Now().UTC().Truncate(time.Microsecond))
		return err
	})
}

// emitEvent commits one outbox event of tenant with its audit row, as every emitter does, and returns its id.
func emitEvent(t *testing.T, tenant, eventType string) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	data, err := structpb.NewStruct(map[string]any{"state": "engaged"})
	if err != nil {
		t.Fatal(err)
	}
	inTx(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenant, Actor: "test", Action: "test.emit",
			Resource: "event", Outcome: "success", Payload: []byte(`{"k":"v"}`)}); err != nil {
			return err
		}
		return (events.OutboxWriter{}).AddTx(ctx, tx, &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: id,
			Source: "urn:pingalert:agentguard:platform:kill", Type: eventType, Subject: "kill-1", Time: time.Now().UTC().Format(time.RFC3339Nano),
			Datacontenttype: "application/json", Dataschema: "https://schemas.agentguard.pingalert.io/v1/kill-event.json",
			Tenantid: tenant, Idempotencykey: "dl:" + id, Traceparent: "00-" + traceID + "-" + spanID + "-01", Data: data})
	})
	return id
}

type deliveryRow struct {
	id, subscription, outbox, state, reason, replayOf string
	attempts, status                                  int
	due                                               bool // available_at <= now()
}

// deliveryRows reads tenant's delivery log on the superuser pool, oldest id first.
func deliveryRows(t *testing.T, tenant string) []deliveryRow {
	t.Helper()
	rows, err := mustFixture(t).admin.Query(`SELECT id::text, subscription_id::text, outbox_id::text, state, reason,
		coalesce(replay_of::text, ''), attempts, last_status, available_at <= now() FROM event_deliveries WHERE tenant_id = $1 ORDER BY id`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []deliveryRow
	for rows.Next() {
		var r deliveryRow
		if err := rows.Scan(&r.id, &r.subscription, &r.outbox, &r.state, &r.reason, &r.replayOf, &r.attempts, &r.status, &r.due); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func deliverer(t *testing.T, tenant string, rc *receiver) Deliverer {
	t.Helper()
	ref, _ := SecretRef(tenant, dlName)
	return Deliverer{DB: mustFixture(t).app, Client: rc.client(), Secrets: mapSecrets{ref: dlKey}, Egress: testEgress(t)}
}

func cycle(t *testing.T, d Deliverer, tenant string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(tenantCtx(t, tenant), 30*time.Second)
	defer cancel()
	n, err := d.Cycle(ctx)
	if err != nil {
		t.Fatalf("cycle: %v", err)
	}
	return n
}

// refuseOutcome makes recording an outcome of delivery id after its send fail: a trigger, on the superuser
// pool, that raises when the row's last_status changes, as every settle after a send does (the lease and
// the settle at the ceiling keep it). It lasts until the returned drop runs or the test ends.
func refuseOutcome(t *testing.T, id string) func() {
	t.Helper()
	name := "dl_refuse_" + strings.ReplaceAll(id, "-", "")
	admin := mustFixture(t).admin
	if _, err := admin.Exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'outcome refused (test)'; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON event_deliveries FOR EACH ROW
		WHEN (OLD.id = '` + id + `'::uuid AND NEW.last_status IS DISTINCT FROM OLD.last_status) EXECUTE FUNCTION ` + name + `()`); err != nil {
		t.Fatal(err)
	}
	drop := func() {
		_, _ = admin.Exec(`DROP TRIGGER IF EXISTS ` + name + ` ON event_deliveries`)
		_, _ = admin.Exec(`DROP FUNCTION IF EXISTS ` + name + `()`)
	}
	t.Cleanup(drop)
	return drop
}

func deadLetters(t *testing.T, tenant string) []string {
	t.Helper()
	rows, err := mustFixture(t).admin.Query(`SELECT payload_redacted->>'reason' FROM audit_events WHERE tenant_id = $1
		AND action = 'agp.event_delivery.dead_letter' ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var reason string
		if err := rows.Scan(&reason); err != nil {
			t.Fatal(err)
		}
		out = append(out, reason)
	}
	return out
}

// TestDeliveryFanoutQueues (F1, F3): each committed event is marked once and queued once per active
// subscription of its type that existed when it was emitted, in its own tenant only.
func TestDeliveryFanoutQueues(t *testing.T) {
	ts := freshTenants(t, 2)
	a, b := ts[0], ts[1]
	past := time.Now().Add(-time.Hour)
	s1 := subscribe(t, a, past, typeKill)
	s2 := subscribe(t, a, past, typeKill, typeApproval)
	s3 := subscribe(t, a, past, typeApproval)
	s4 := subscribe(t, a, past, typeKill)
	unsubscribe(t, a, s4)
	s5 := subscribe(t, a, time.Now().Add(time.Hour), typeKill) // created after the event
	sB := subscribe(t, b, past, typeKill)
	e1 := emitEvent(t, a, typeKill)
	e2 := emitEvent(t, a, typeApproval)
	eB := emitEvent(t, b, typeKill)
	d := Deliverer{DB: mustFixture(t).app}
	// An event older than every active subscription of its tenant is never marked.
	late := freshTenants(t, 1)[0]
	subscribe(t, late, time.Now().Add(time.Hour), typeKill)
	emitEvent(t, late, typeKill)
	if marked, err := d.fanout(tenantCtx(t, late)); err != nil || marked != 0 {
		t.Fatalf("fanout of an event older than every subscription marked %d (%v)", marked, err)
	}
	// The emission time is the event id's millisecond: a subscription created at that instant receives the
	// event, one created 1 ms later does not.
	edge := freshTenants(t, 1)[0]
	edgeEvent := emitEvent(t, edge, typeKill)
	var emitted time.Time
	if err := mustFixture(t).admin.QueryRow(`SELECT uuid_extract_timestamp($1::uuid)`, edgeEvent).Scan(&emitted); err != nil ||
		!emitted.Equal(emitted.Truncate(time.Millisecond)) {
		t.Fatalf("emission time %v (%v), want a whole millisecond", emitted, err)
	}
	sAt := subscribe(t, edge, emitted, typeKill)
	subscribe(t, edge, emitted.Add(time.Millisecond), typeKill)
	if marked, err := d.fanout(tenantCtx(t, edge)); err != nil || marked != 1 {
		t.Fatalf("fanout at the emission instant marked %d (%v)", marked, err)
	}
	if rows := deliveryRows(t, edge); len(rows) != 1 || rows[0].subscription != sAt {
		t.Fatalf("queued at the emission instant %+v, want only the subscription created then", rows)
	}
	marked, err := d.fanout(tenantCtx(t, a))
	if err != nil || marked != 2 {
		t.Fatalf("fanout A: %d %v", marked, err)
	}
	got := map[string]bool{}
	for _, r := range deliveryRows(t, a) {
		if r.state != DeliveryPending || r.attempts != 0 || !r.due || r.replayOf != "" {
			t.Errorf("queued row %+v", r)
		}
		got[r.outbox+"/"+r.subscription] = true
	}
	want := map[string]bool{e1 + "/" + s1: true, e1 + "/" + s2: true, e2 + "/" + s2: true, e2 + "/" + s3: true}
	if len(got) != len(want) {
		t.Fatalf("queued %v, want %v (s4 deleted, s5 created later)", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("missing %s in %v", k, got)
		}
	}
	_ = s5
	if marked, err := d.fanout(tenantCtx(t, a)); err != nil || marked != 0 || len(deliveryRows(t, a)) != 4 {
		t.Fatalf("second fanout: %d %v", marked, err)
	}
	if rows := deliveryRows(t, b); len(rows) != 0 {
		t.Fatalf("A's fanout queued B's rows: %v", rows)
	}
	if marked, err := d.fanout(tenantCtx(t, b)); err != nil || marked != 1 {
		t.Fatalf("fanout B: %d %v", marked, err)
	}
	if rows := deliveryRows(t, b); len(rows) != 1 || rows[0].outbox != eB || rows[0].subscription != sB {
		t.Fatalf("B's rows %v", rows)
	}
	// The binding is also a predicate: on the superuser pool, bound to C, only C's event is marked.
	more := freshTenants(t, 2)
	for _, tenant := range more {
		subscribe(t, tenant, past, typeKill)
		emitEvent(t, tenant, typeKill)
	}
	if marked, err := (Deliverer{DB: mustFixture(t).admin}).fanout(tenantCtx(t, more[0])); err != nil || marked != 1 {
		t.Fatalf("superuser fanout bound to C marked %d (%v)", marked, err)
	}
	if rows := deliveryRows(t, more[0]); len(rows) != 1 {
		t.Fatalf("C's rows %+v", rows)
	}
	if rows := deliveryRows(t, more[1]); len(rows) != 0 {
		t.Fatalf("a superuser fan-out bound to C queued D's rows %+v", rows)
	}
}

// TestDeliverySignedToReceiver (F4, F9): one signed POST of the CloudEvent; the row ends delivered with
// the status; a second cycle sends nothing; no row or audit text holds the secret.
func TestDeliverySignedToReceiver(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	sub := subscribe(t, a, time.Now().Add(-time.Hour), typeKill)
	event := emitEvent(t, a, typeKill)
	rc := newReceiver(t, http.StatusNoContent)
	d := deliverer(t, a, rc)
	if n := cycle(t, d, a); n != 1 {
		t.Fatalf("cycle took %d", n)
	}
	reqs := rc.got()
	if len(reqs) != 1 || !reqs[0].valid {
		t.Fatalf("receiver saw %d requests, signature valid %v", len(reqs), len(reqs) == 1 && reqs[0].valid)
	}
	rows := deliveryRows(t, a)
	if len(rows) != 1 || rows[0].state != DeliveryDelivered || rows[0].status != 204 || rows[0].attempts != 1 || rows[0].reason != "" || rows[0].subscription != sub {
		t.Fatalf("rows %+v", rows)
	}
	if reqs[0].event["id"] != event || reqs[0].event["tenantid"] != a || reqs[0].event["type"] != typeKill ||
		reqs[0].header.Get(HeaderDeliveryID) != rows[0].id || reqs[0].header.Get("Content-Type") != "application/cloudevents+json" {
		t.Fatalf("request %v %v", reqs[0].event, reqs[0].header)
	}
	if n := cycle(t, d, a); n != 0 || len(rc.got()) != 1 {
		t.Fatalf("second cycle sent again: %d", n)
	}
	var leaks int
	if err := mustFixture(t).admin.QueryRow(`SELECT (SELECT count(*) FROM event_deliveries WHERE tenant_id = $1 AND row_to_json(event_deliveries)::text LIKE '%' || $2 || '%')
		+ (SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND payload_redacted::text LIKE '%' || $2 || '%')`, a, dlKey).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("the secret is stored: %d %v", leaks, err)
	}
}

// TestDeliveryRetryThenDeadLetter (F4, F7, F13): a 503 is retried after the backoff, never at once; at
// the attempt ceiling the delivery is dead, with one audit row, and never sent again; each attempt has a
// new nonce; once the receiver is fixed, a replay of the dead delivery delivers it.
func TestDeliveryRetryThenDeadLetter(t *testing.T) {
	ts := freshTenants(t, 2)
	a, b := ts[0], ts[1]
	for _, tenant := range ts {
		seedTenant(t, tenant)
		subscribe(t, tenant, time.Now().Add(-time.Hour), typeKill)
		emitEvent(t, tenant, typeKill)
	}
	rc := newReceiver(t, http.StatusServiceUnavailable)
	d := deliverer(t, a, rc)
	if n := cycle(t, d, a); n != 1 {
		t.Fatalf("cycle took %d", n)
	}
	rows := deliveryRows(t, a)
	if len(rows) != 1 || rows[0].state != DeliveryPending || rows[0].attempts != 1 || rows[0].status != 503 ||
		rows[0].reason != ReasonReceiverUnavailable || rows[0].due {
		t.Fatalf("after one 503: %+v", rows)
	}
	var wait float64
	if err := mustFixture(t).admin.QueryRow(`SELECT extract(epoch FROM available_at - now()) FROM event_deliveries WHERE id = $1`, rows[0].id).Scan(&wait); err != nil || wait < 20 || wait > 40 {
		t.Fatalf("retry due in %v s (%v), want about 30", wait, err)
	}
	if n := cycle(t, d, a); n != 0 || len(rc.got()) != 1 {
		t.Fatalf("retried before its time: %d", n)
	}
	if _, err := mustFixture(t).admin.Exec(`UPDATE event_deliveries SET available_at = now() WHERE id = $1`, rows[0].id); err != nil {
		t.Fatal(err)
	}
	if n := cycle(t, d, a); n != 1 || len(rc.got()) != 2 {
		t.Fatalf("second attempt: took %d, sent %d", n, len(rc.got()))
	}
	if err := mustFixture(t).admin.QueryRow(`SELECT extract(epoch FROM available_at - now()) FROM event_deliveries WHERE id = $1`, rows[0].id).Scan(&wait); err != nil || wait < 50 || wait > 70 {
		t.Fatalf("second retry due in %v s (%v), want about 60", wait, err)
	}

	rcB := newReceiver(t, http.StatusServiceUnavailable)
	dB := deliverer(t, b, rcB)
	dB.Backoff = func(int) time.Duration { return 0 }
	dB.MaxAttempts = 3
	for i := 1; i <= 3; i++ { // a retrying subscription is tried once per cycle
		if n := cycle(t, dB, b); n != 1 || len(rcB.got()) != i {
			t.Fatalf("cycle %d took %d, sent %d", i, n, len(rcB.got()))
		}
	}
	rows = deliveryRows(t, b)
	if len(rows) != 1 || rows[0].state != DeliveryDead || rows[0].attempts != 3 || rows[0].reason != ReasonReceiverUnavailable || rows[0].status != 503 {
		t.Fatalf("at the ceiling: %+v", rows)
	}
	if got := deadLetters(t, b); len(got) != 1 || got[0] != ReasonReceiverUnavailable {
		t.Fatalf("dead-letter audit %v", got)
	}
	if n := cycle(t, dB, b); n != 0 || len(rcB.got()) != 3 {
		t.Fatalf("a dead delivery was sent again: %d", n)
	}

	// The recovery: the receiver is fixed and a tenant administrator replays the dead delivery.
	rcB.set(http.StatusNoContent)
	dead := rows[0].id
	rec := newEnv(t, mustFixture(t).app).do(actorCtx(t, b, adminID, "admin", "rq-dead"), "POST",
		pathSubs+"/"+rows[0].subscription+"/replay?from_cursor="+dead, "")
	var replayed ReplayResult
	if rec.Code != 202 || json.Unmarshal(rec.Body.Bytes(), &replayed) != nil || replayed.Replayed != 1 {
		t.Fatalf("replay of the dead delivery: %d %s", rec.Code, rec.Body.String())
	}
	if n := cycle(t, dB, b); n != 1 || len(rcB.got()) != 4 || !rcB.got()[3].valid {
		t.Fatalf("the replay: took %d, sent %d", n, len(rcB.got()))
	}
	rows = deliveryRows(t, b)
	if len(rows) != 2 || rows[0].id != dead || rows[0].state != DeliveryDead || rows[1].replayOf != dead || rows[1].state != DeliveryDelivered {
		t.Fatalf("after the replay: %+v", rows)
	}
	if !distinctNonces(rcB.got()) {
		t.Fatal("a nonce repeated across attempts")
	}
}

// TestDeliveryRefusedOutcomes (F5, F6, F8, F9, F10): each refusal ends the delivery dead with its reason
// (a missing secret only at the ceiling, in the second cycle), sends nothing unless the refusal is the
// receiver's, and writes one dead-letter audit row holding only the reason and the event type.
func TestDeliveryRefusedOutcomes(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		setup  func(t *testing.T, tenant, sub string, d *Deliverer)
		reason string
		sent   int
	}{
		{"redirect", http.StatusFound, nil, ReasonRedirectRefused, 1},
		{"rejected", http.StatusBadRequest, nil, ReasonReceiverRejected, 1},
		{"endpoint not allowed", http.StatusNoContent, func(t *testing.T, _, _ string, d *Deliverer) {
			d.Egress = allowList(t, false, "other.example.com:443")
		}, ReasonEndpointRefused, 0},
		{"subscription deleted", http.StatusNoContent, func(t *testing.T, tenant, sub string, d *Deliverer) {
			unsubscribe(t, tenant, sub)
		}, ReasonSubscriptionDeleted, 0},
		{"secret missing", http.StatusNoContent, func(t *testing.T, _, _ string, d *Deliverer) {
			d.Secrets, d.MaxAttempts, d.Backoff = mapSecrets{}, 2, func(int) time.Duration { return 0 }
		}, ReasonSecretUnavailable, 0},
		{"address refused", http.StatusNoContent, func(t *testing.T, _, _ string, d *Deliverer) {
			d.Client = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, ErrAddressRefused
			}}}
		}, ReasonAddressRefused, 0},
		{"outbox row missing", http.StatusNoContent, nil, ReasonOutboxRowMissing, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := freshTenants(t, 1)[0]
			seedTenant(t, tenant)
			sub := subscribe(t, tenant, time.Now().Add(-time.Hour), typeKill)
			event := emitEvent(t, tenant, typeKill)
			rc := newReceiver(t, c.status)
			d := deliverer(t, tenant, rc)
			if _, err := d.fanout(tenantCtx(t, tenant)); err != nil {
				t.Fatal(err)
			}
			if c.reason == ReasonOutboxRowMissing {
				if _, err := mustFixture(t).admin.Exec(`DELETE FROM outbox_events WHERE id = $1`, event); err != nil {
					t.Fatal(err)
				}
			}
			if c.setup != nil {
				c.setup(t, tenant, sub, &d)
			}
			cycle(t, d, tenant)
			cycle(t, d, tenant)
			rows := deliveryRows(t, tenant)
			if len(rows) != 1 || rows[0].state != DeliveryDead || rows[0].reason != c.reason {
				t.Fatalf("rows %+v, want dead %s", rows, c.reason)
			}
			if len(rc.got()) != c.sent {
				t.Fatalf("sent %d, want %d", len(rc.got()), c.sent)
			}
			if got := deadLetters(t, tenant); len(got) != 1 || got[0] != c.reason {
				t.Fatalf("dead-letter audit %v", got)
			}
			var exact int
			if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1
				AND action = 'agp.event_delivery.dead_letter' AND payload_redacted::jsonb - 'reason' - 'event_type' = '{}'::jsonb
				AND payload_redacted->>'event_type' = $2`, tenant, typeKill).Scan(&exact); err != nil || exact != 1 {
				t.Fatalf("dead-letter payload is not exactly the reason and the event type: %d %v", exact, err)
			}
		})
	}
}

// TestDeliveryTenantBoundaries (F1, F11): a cycle bound to one tenant sends only that tenant's events,
// also on the superuser pool, where a replay bound to another tenant queues nothing of it; an inactive
// tenant's deliveries wait, untried, until it is active again.
func TestDeliveryTenantBoundaries(t *testing.T) {
	ts := freshTenants(t, 2)
	a, b := ts[0], ts[1]
	for _, tenant := range ts {
		seedTenant(t, tenant)
		subscribe(t, tenant, time.Now().Add(-time.Hour), typeKill)
		emitEvent(t, tenant, typeKill)
	}
	rc := newReceiver(t, http.StatusNoContent)
	if n := cycle(t, deliverer(t, a, rc), a); n != 1 {
		t.Fatalf("A took %d", n)
	}
	for _, r := range rc.got() {
		if r.event["tenantid"] != a {
			t.Fatalf("A's cycle sent %v", r.event["tenantid"])
		}
	}
	if rows := deliveryRows(t, b); len(rows) != 0 {
		t.Fatalf("A's cycle touched B: %v", rows)
	}
	// The binding is also a predicate: on the superuser pool a cycle bound to A leaves B's due delivery
	// alone, and a replay bound to B of A's subscription queues nothing.
	rcB := newReceiver(t, http.StatusNoContent)
	if _, err := deliverer(t, b, rcB).fanout(tenantCtx(t, b)); err != nil {
		t.Fatal(err)
	}
	asSuperuser := deliverer(t, a, rc)
	asSuperuser.DB = mustFixture(t).admin
	if n := cycle(t, asSuperuser, a); n != 0 || len(rc.got()) != 1 || len(rcB.got()) != 0 {
		t.Fatalf("a superuser cycle bound to A: took %d, sent %d", n, len(rc.got()))
	}
	if rows := deliveryRows(t, b); len(rows) != 1 || rows[0].state != DeliveryPending || rows[0].attempts != 0 {
		t.Fatalf("B's row after a superuser cycle bound to A: %+v", rows)
	}
	rowsA := deliveryRows(t, a)
	rec := newEnv(t, mustFixture(t).admin).do(actorCtx(t, b, adminID, "admin", "rb-cross"), "POST",
		pathSubs+"/"+rowsA[0].subscription+"/replay?from_cursor="+rowsA[0].id, "")
	if (rec.Code != 202 && rec.Code != 404) || (rec.Code == 202 && strings.TrimSpace(rec.Body.String()) != `{"replayed":0}`) || len(deliveryRows(t, a)) != 1 {
		t.Fatalf("a superuser replay bound to B of A's subscription: %d %s", rec.Code, rec.Body.String())
	}
	su := newEnv(t, mustFixture(t).admin)
	keyPath := pathSubs + "/" + rowsA[0].subscription + "/replay?from_cursor=" + rowsA[0].id
	if rec := su.do(actorCtx(t, a, adminID, "admin", "rk-shared"), "POST", keyPath, ""); rec.Code != 202 || strings.TrimSpace(rec.Body.String()) != `{"replayed":1}` {
		t.Fatalf("A's superuser replay: %d %s", rec.Code, rec.Body.String())
	}
	if rec := su.do(actorCtx(t, b, adminID, "admin", "rk-shared"), "POST", keyPath, ""); rec.Code == 202 && strings.TrimSpace(rec.Body.String()) != `{"replayed":0}` {
		t.Fatalf("a superuser replay bound to B answered A's count: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := mustFixture(t).admin.Exec(`UPDATE tenants SET state = 'suspended' WHERE id = $1`, b); err != nil {
		t.Fatal(err)
	}
	if n := cycle(t, deliverer(t, b, rcB), b); n != 0 || len(rcB.got()) != 0 {
		t.Fatalf("a suspended tenant was delivered: %d", n)
	}
	if rows := deliveryRows(t, b); len(rows) != 1 || rows[0].state != DeliveryPending || rows[0].attempts != 0 {
		t.Fatalf("suspended tenant's row %+v", rows)
	}
	if _, err := mustFixture(t).admin.Exec(`UPDATE tenants SET state = 'active' WHERE id = $1`, b); err != nil {
		t.Fatal(err)
	}
	if n := cycle(t, deliverer(t, b, rcB), b); n != 1 || len(rcB.got()) != 1 {
		t.Fatalf("resumed tenant: %d", n)
	}
}

// TestDeliveryStaleOutcomeRefused (F15): a settle or retry of an earlier take-up is refused once a later
// lease has raised the attempt count.
func TestDeliveryStaleOutcomeRefused(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	subscribe(t, a, time.Now().Add(-time.Hour), typeKill)
	emitEvent(t, a, typeKill)
	d := deliverer(t, a, newReceiver(t, http.StatusNoContent))
	ctx := tenantCtx(t, a)
	if _, err := d.fanout(ctx); err != nil {
		t.Fatal(err)
	}
	first, found, err := d.lease(ctx, a, []string{})
	if err != nil || !found || first.Attempts != 1 {
		t.Fatalf("first lease %+v %v %v", first, found, err)
	}
	if _, err := mustFixture(t).admin.Exec(`UPDATE event_deliveries SET available_at = now() WHERE id = $1`, first.ID); err != nil {
		t.Fatal(err)
	}
	second, found, err := d.lease(ctx, a, []string{})
	if err != nil || !found || second.ID != first.ID || second.Attempts != 2 {
		t.Fatalf("second lease %+v %v %v", second, found, err)
	}
	for name, stale := range map[string]func() error{
		"settle": func() error {
			tx, err := d.begin(ctx)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if err := settleDelivery(ctx, tx, first.ID, first.Attempts, 204, DeliveryDelivered, ""); err != nil {
				return err
			}
			return commit(tx)
		},
		"retry": func() error {
			tx, err := d.begin(ctx)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if err := retryDelivery(ctx, tx, first.ID, first.Attempts, 503, ReasonReceiverUnavailable); err != nil {
				return err
			}
			return commit(tx)
		},
	} {
		if err := stale(); !errors.Is(err, ErrConflict) {
			t.Fatalf("a stale %s of the first take-up: %v, want ErrConflict", name, err)
		}
	}
	if rows := deliveryRows(t, a); len(rows) != 1 || rows[0].state != DeliveryPending || rows[0].attempts != 2 || rows[0].status != 0 || rows[0].reason != "" {
		t.Fatalf("after the stale outcomes %+v", rows)
	}
}

// TestDeliveryClaimSkipsLocked (F11): a delivery another publisher holds is skipped, not waited for.
func TestDeliveryClaimSkipsLocked(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	subscribe(t, a, time.Now().Add(-time.Hour), typeKill)
	emitEvent(t, a, typeKill)
	rc := newReceiver(t, http.StatusNoContent)
	d := deliverer(t, a, rc)
	if _, err := d.fanout(tenantCtx(t, a)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	holder, err := mustFixture(t).admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(ctx, `SELECT id FROM event_deliveries WHERE tenant_id = $1 FOR UPDATE`, a); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(tenantCtx(t, a), 3*time.Second)
	defer stop()
	if n, err := d.Cycle(short); err != nil || n != 0 || len(rc.got()) != 0 {
		t.Fatalf("a held delivery: took %d, %v", n, err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n := cycle(t, d, a); n != 1 || len(rc.got()) != 1 {
		t.Fatalf("after release: %d", n)
	}
}

// TestDeliveryOutcomeNotRecorded (F15): a take-up is counted before its send. When the outcome cannot be
// recorded after the send, the delivery is not sent again at once: the tenant's next delivery goes
// first, the delivery is sent again only once due, and one taken up to the ceiling ends dead without
// another send.
func TestDeliveryOutcomeNotRecorded(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	x := subscribe(t, a, time.Now().Add(-2*time.Hour), typeKill)
	y := subscribe(t, a, time.Now().Add(-time.Hour), typeKill)
	emitEvent(t, a, typeKill)
	rc := newReceiver(t, http.StatusNoContent)
	d := deliverer(t, a, rc)
	if _, err := d.fanout(tenantCtx(t, a)); err != nil {
		t.Fatal(err)
	}
	rows := deliveryRows(t, a)
	if len(rows) != 2 || rows[0].subscription != x || rows[1].subscription != y {
		t.Fatalf("queued %+v", rows)
	}
	xRow, yRow := rows[0].id, rows[1].id
	drop := refuseOutcome(t, xRow)
	ctx, cancel := context.WithTimeout(tenantCtx(t, a), 30*time.Second)
	defer cancel()
	if n, err := d.Cycle(ctx); err == nil || n != 0 || len(rc.got()) != 1 {
		t.Fatalf("the refused outcome: took %d (%v), sent %d", n, err, len(rc.got()))
	}
	if rows := deliveryRows(t, a); rows[0].state != DeliveryPending || rows[0].attempts != 1 || rows[0].due {
		t.Fatalf("after the refused outcome %+v, want pending, attempts 1, not due", rows[0])
	}
	if n := cycle(t, d, a); n != 1 || len(rc.got()) != 2 || rc.got()[1].header.Get(HeaderDeliveryID) != yRow {
		t.Fatalf("the next cycle took %d and sent %d, want Y's delivery only", n, len(rc.got()))
	}
	drop()
	if _, err := mustFixture(t).admin.Exec(`UPDATE event_deliveries SET available_at = now() WHERE id = $1`, xRow); err != nil {
		t.Fatal(err)
	}
	if n := cycle(t, d, a); n != 1 || len(rc.got()) != 3 {
		t.Fatalf("once due: took %d, sent %d", n, len(rc.got()))
	}
	if rows := deliveryRows(t, a); rows[0].state != DeliveryDelivered || rows[0].attempts != 2 {
		t.Fatalf("delivered at last: %+v", rows[0])
	}

	// At a ceiling of 1: taken up once, the outcome refused, then dead without a second send.
	b := freshTenants(t, 1)[0]
	seedTenant(t, b)
	subscribe(t, b, time.Now().Add(-time.Hour), typeKill)
	emitEvent(t, b, typeKill)
	rcB := newReceiver(t, http.StatusServiceUnavailable)
	dB := deliverer(t, b, rcB)
	dB.Backoff, dB.MaxAttempts = func(int) time.Duration { return 0 }, 1
	if _, err := dB.fanout(tenantCtx(t, b)); err != nil {
		t.Fatal(err)
	}
	refuseOutcome(t, deliveryRows(t, b)[0].id)
	ctxB, cancelB := context.WithTimeout(tenantCtx(t, b), 30*time.Second)
	defer cancelB()
	if _, err := dB.Cycle(ctxB); err == nil || len(rcB.got()) != 1 {
		t.Fatalf("the refused outcome at the ceiling: %v, sent %d", err, len(rcB.got()))
	}
	if n := cycle(t, dB, b); n != 1 || len(rcB.got()) != 1 {
		t.Fatalf("past the ceiling: took %d, sent %d", n, len(rcB.got()))
	}
	rows = deliveryRows(t, b)
	if len(rows) != 1 || rows[0].state != DeliveryDead || rows[0].attempts != 1 || rows[0].reason != ReasonReceiverUnavailable {
		t.Fatalf("past the ceiling: %+v", rows)
	}
	if got := deadLetters(t, b); len(got) != 1 || got[0] != ReasonReceiverUnavailable {
		t.Fatalf("dead-letter audit %v", got)
	}
}

// TestDeliverySkipsRetryingSubscription (F17): a subscription whose attempt ends in a retry is not tried
// again in the same cycle; the tenant's other subscriptions go on.
func TestDeliverySkipsRetryingSubscription(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	down := subscribeTo(t, a, "https://hooks.example.com/ent/down", time.Now().Add(-2*time.Hour), typeKill)
	up := subscribe(t, a, time.Now().Add(-time.Hour), typeKill)
	emitEvent(t, a, typeKill)
	emitEvent(t, a, typeKill)
	rc := newReceiver(t, http.StatusNoContent)
	rc.paths["/ent/down"] = http.StatusServiceUnavailable
	if n := cycle(t, deliverer(t, a, rc), a); n != 3 {
		t.Fatalf("cycle took %d, want 3 (one attempt of the failing subscription, two of the other)", n)
	}
	sent := map[string]int{}
	for _, r := range rc.got() {
		sent[r.path]++
	}
	if sent["/ent/down"] != 1 || sent["/ent/events"] != 2 {
		t.Fatalf("sent %v", sent)
	}
	states := map[string]int{}
	for _, r := range deliveryRows(t, a) {
		states[r.subscription+"/"+r.state]++
	}
	if states[down+"/"+DeliveryPending] != 2 || states[up+"/"+DeliveryDelivered] != 2 {
		t.Fatalf("states %v", states)
	}
}

// TestDeliveryLimits (F16): the log pages at 100, a replay queues at most 500, a cycle takes up at most
// 50 and a fan-out statement marks at most 100.
func TestDeliveryLimits(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	e := newEnv(t, mustFixture(t).app)
	sub := subscribe(t, a, time.Now().Add(-time.Hour), typeKill)
	admin := mustFixture(t).admin
	if _, err := admin.Exec(`INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type)
		SELECT uuidv7(), $1, $2, gen_random_uuid(), 'platform.kill.engaged' FROM generate_series(1, 501)`, a, sub); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`UPDATE event_deliveries SET state = 'dead', reason = 'receiver_rejected', settled_at = now()
		WHERE tenant_id = $1`, a); err != nil {
		t.Fatal(err)
	}
	rows := deliveryRows(t, a)
	if len(rows) != 501 {
		t.Fatalf("seeded %d", len(rows))
	}
	auditor := actorCtx(t, a, auditorID, "auditor", "")
	page := func(query string) int {
		t.Helper()
		rec := e.do(auditor, "GET", pathSubs+"/"+sub+"/deliveries"+query, "")
		var list deliveryList
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &list) != nil {
			t.Fatalf("deliveries%s: %d %s", query, rec.Code, rec.Body.String())
		}
		return len(list.Items)
	}
	if n := page(""); n != 100 {
		t.Fatalf("first page %d, want 100", n)
	}
	if n := page("?after=" + rows[499].id); n != 1 {
		t.Fatalf("after the 500th %d, want 1", n)
	}
	replayFromFirst := func(key string) int {
		t.Helper()
		rec := e.do(actorCtx(t, a, adminID, "admin", key), "POST", pathSubs+"/"+sub+"/replay?from_cursor="+rows[0].id, "")
		var out ReplayResult
		if rec.Code != 202 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("replay %s: %d %s", key, rec.Code, rec.Body.String())
		}
		return out.Replayed
	}
	if n := replayFromFirst("lim-1"); n != 500 {
		t.Fatalf("a replay queued %d, want 500", n)
	}
	if n := replayFromFirst("lim-2"); n != 1 {
		t.Fatalf("the next replay queued %d, want 1", n)
	}
	// 501 due replays whose outbox rows are absent: each ends dead before any send, 50 per cycle.
	rc := newReceiver(t, http.StatusNoContent)
	if n := cycle(t, deliverer(t, a, rc), a); n != 50 || len(rc.got()) != 0 {
		t.Fatalf("a cycle took %d and sent %d, want 50 and 0", n, len(rc.got()))
	}
	// 101 new events: one fan-out statement marks 100, the next 1.
	f := freshTenants(t, 1)[0]
	subscribe(t, f, time.Now().Add(-time.Hour), typeKill)
	for range 101 {
		emitEvent(t, f, typeKill)
	}
	d := Deliverer{DB: mustFixture(t).app}
	for i, want := range []int{100, 1} {
		if marked, err := d.fanout(tenantCtx(t, f)); err != nil || marked != want {
			t.Fatalf("fan-out %d marked %d (%v), want %d", i+1, marked, err, want)
		}
	}
	g := freshTenants(t, 1)[0]
	seedTenant(t, g)
	subscribe(t, g, time.Now().Add(-time.Hour), typeKill)
	for range 101 {
		emitEvent(t, g, typeKill)
	}
	cycle(t, deliverer(t, g, newReceiver(t, http.StatusNoContent)), g)
	var marks int
	if err := admin.QueryRow(`SELECT count(*) FROM event_delivery_fanout WHERE tenant_id = $1`, g).Scan(&marks); err != nil || marks != 101 {
		t.Fatalf("one cycle marked %d (%v), want 101", marks, err)
	}
}

type deliveryList struct {
	Items []Delivery `json:"items"`
}

// TestDeliveryReplayRoutes (F2, F10, F13): the deliveries read and the replay, per tenant and per
// subscription, audited, and idempotent under the key; a replayed delivery is sent again with a new
// delivery id; only settled first deliveries are replayed.
func TestDeliveryReplayRoutes(t *testing.T) {
	ts := freshTenants(t, 2)
	a, b := ts[0], ts[1]
	seedTenant(t, a)
	e := newEnv(t, mustFixture(t).app)
	sub := e.create(t, a, "r1", b1(dlEndpoint))
	subscribe(t, a, time.Now().Add(-time.Hour), typeKill) // a second subscription of the tenant
	first := emitEvent(t, a, typeKill)
	second := emitEvent(t, a, typeKill)
	rc := newReceiver(t, http.StatusNoContent)
	d := deliverer(t, a, rc)
	if n := cycle(t, d, a); n != 4 {
		t.Fatalf("cycle took %d", n)
	}
	third := emitEvent(t, a, typeKill)
	if _, err := d.fanout(tenantCtx(t, a)); err != nil {
		t.Fatal(err)
	}

	// The log: this subscription's rows only, lowest id first, paged by after.
	auditor := actorCtx(t, a, auditorID, "auditor", "")
	rec := e.do(auditor, "GET", pathSubs+"/"+sub.ID+"/deliveries", "")
	var list deliveryList
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list.Items) != 3 {
		t.Fatalf("deliveries %d %s", rec.Code, rec.Body.String())
	}
	if list.Items[0].EventID != first || list.Items[1].EventID != second || list.Items[2].EventID != third ||
		list.Items[0].State != DeliveryDelivered || list.Items[0].SettledAt == nil || list.Items[0].NextAttemptAt != nil ||
		list.Items[0].LastStatus != 204 || list.Items[2].State != DeliveryPending || list.Items[2].NextAttemptAt == nil ||
		list.Items[2].SettledAt != nil || list.Items[0].SubscriptionID != sub.ID {
		t.Fatalf("deliveries %s", rec.Body.String())
	}
	rec = e.do(auditor, "GET", pathSubs+"/"+sub.ID+"/deliveries?after="+list.Items[0].ID, "")
	var page deliveryList
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 2 || page.Items[0].ID != list.Items[1].ID {
		t.Fatalf("page after the first %d %s", rec.Code, rec.Body.String())
	}

	// Who may replay, and whose.
	if rec := e.do(auditor, "POST", pathSubs+"/"+sub.ID+"/replay?from_cursor="+list.Items[0].ID, ""); rec.Code != 403 {
		t.Fatalf("auditor replay %d", rec.Code)
	}
	bAdmin := actorCtx(t, b, adminID, "admin", "rb")
	if rec := e.do(bAdmin, "GET", pathSubs+"/"+sub.ID+"/deliveries", ""); rec.Code != 404 {
		t.Fatalf("B reads A's deliveries: %d", rec.Code)
	}
	if rec := e.do(bAdmin, "POST", pathSubs+"/"+sub.ID+"/replay?from_cursor="+list.Items[0].ID, ""); rec.Code != 404 {
		t.Fatalf("B replays A's subscription: %d", rec.Code)
	}

	replayAt := func(key, from string) (int, ReplayResult) {
		t.Helper()
		rec := e.do(actorCtx(t, a, adminID, "admin", key), "POST", pathSubs+"/"+sub.ID+"/replay?from_cursor="+from, "")
		var out ReplayResult
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	rows := len(deliveryRows(t, a))
	if code, out := replayAt("rp1", list.Items[1].ID); code != 202 || out.Replayed != 1 {
		t.Fatalf("replay from the second (the third still pending): %d %+v", code, out)
	}
	if code, out := replayAt("rp1", list.Items[1].ID); code != 202 || out.Replayed != 1 || len(deliveryRows(t, a)) != rows+1 {
		t.Fatalf("replay of the key: %d %+v", code, out)
	}
	if code, _ := replayAt("rp1", list.Items[0].ID); code != 409 {
		t.Fatalf("key reused with another cursor: %d", code)
	}
	if code, out := replayAt("rp2", list.Items[0].ID); code != 202 || out.Replayed != 1 {
		t.Fatalf("replay from the first (the second's replay pending): %d %+v", code, out)
	}
	var audited, evented int
	if err := mustFixture(t).admin.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.event_subscription.replay'),
		(SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'agp.event-subscription.replayed')`, a).Scan(&audited, &evented); err != nil || audited != 2 || evented != 2 {
		t.Fatalf("replay audit %d events %d (%v)", audited, evented, err)
	}

	// The replays are sent with new delivery ids and the same events.
	if n := cycle(t, d, a); n != 4 {
		t.Fatalf("third and replays taken %d", n)
	}
	reqs := rc.got()
	seen := map[any]int{}
	ids := map[string]bool{}
	for _, r := range reqs {
		seen[r.event["id"]]++
		ids[r.header.Get(HeaderDeliveryID)] = true
	}
	if len(reqs) != 8 || len(ids) != 8 || seen[first] != 3 || seen[second] != 3 || seen[third] != 2 || !distinctNonces(reqs) {
		t.Fatalf("sent %d with %d delivery ids, events %v, distinct nonces %v", len(reqs), len(ids), seen, distinctNonces(reqs))
	}
	for _, r := range deliveryRows(t, a) {
		if r.replayOf != "" && (r.state != DeliveryDelivered || (r.replayOf != list.Items[0].ID && r.replayOf != list.Items[1].ID)) {
			t.Fatalf("replay row %+v", r)
		}
	}
	// Only first deliveries are replayed, never a replay.
	if code, out := replayAt("rp3", list.Items[0].ID); code != 202 || out.Replayed != 3 {
		t.Fatalf("replay of the three settled firsts: %d %+v", code, out)
	}

	// A deleted subscription is never replayed; its log stays readable.
	if rec := e.do(actorCtx(t, a, adminID, "admin", "rd"), "DELETE", pathSubs+"/"+sub.ID, ""); rec.Code != 204 {
		t.Fatalf("delete %d", rec.Code)
	}
	if code, _ := replayAt("rp4", list.Items[0].ID); code != 404 {
		t.Fatalf("replay of a deleted subscription: %d", code)
	}
	rec = e.do(auditor, "GET", pathSubs+"/"+sub.ID+"/deliveries", "")
	var after deliveryList
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &after) != nil || len(after.Items) != 8 {
		t.Fatalf("a deleted subscription's log %d %s", rec.Code, rec.Body.String())
	}
}
