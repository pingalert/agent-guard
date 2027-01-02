package eventsub

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	unitDeliveryID = "01999999-0000-7000-8000-0000000001f1"
	unitNonce      = "0123456789abcdef0123456789abcdef"
	unitSigningKey = "placeholder-signing-key-not-a-secret"
)

var unitSendTime = time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)

// mapSecrets is a SecretProvider over a fixed map.
type mapSecrets map[string]string

func (m mapSecrets) Get(_ context.Context, name string) ([]byte, error) {
	v, ok := m[name]
	if !ok {
		return nil, errors.New("secret unavailable")
	}
	return []byte(v), nil
}

// refusingConnector is a database that counts connection attempts and refuses each.
type refusingConnector struct{ dials *atomic.Int32 }

func (c refusingConnector) Connect(context.Context) (driver.Conn, error) {
	c.dials.Add(1)
	return nil, errors.New("no database")
}

func (c refusingConnector) Driver() driver.Driver { return nil }

// TestDeliveryBackoff (F7): 30 s doubling, capped at one hour, and a ceiling that ends the schedule.
func TestDeliveryBackoff(t *testing.T) {
	for attempt, want := range map[int]time.Duration{
		0: 30 * time.Second, 1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute, 7: 32 * time.Minute,
		8: time.Hour, 9: time.Hour, 40: time.Hour,
	} {
		if got := DeliveryBackoff(attempt); got != want {
			t.Errorf("DeliveryBackoff(%d) = %v, want %v", attempt, got, want)
		}
	}
	if DefaultMaxAttempts != 12 {
		t.Errorf("DefaultMaxAttempts = %d", DefaultMaxAttempts)
	}
	if got := (Deliverer{}).maxAttempts(); got != DefaultMaxAttempts {
		t.Errorf("zero MaxAttempts = %d", got)
	}
	if got := (Deliverer{MaxAttempts: 3}).maxAttempts(); got != 3 {
		t.Errorf("MaxAttempts 3 = %d", got)
	}
}

// TestClassifyDeliveryOutcome (F5, F6, F7): which answers are final and which are retried.
func TestClassifyDeliveryOutcome(t *testing.T) {
	refused := fmt.Errorf("dial: %w", ErrAddressRefused)
	for _, c := range []struct {
		name   string
		status int
		err    error
		want   outcome
	}{
		{"200", 200, nil, outcome{state: DeliveryDelivered, status: 200}},
		{"204", 204, nil, outcome{state: DeliveryDelivered, status: 204}},
		{"301", 301, nil, outcome{state: DeliveryDead, reason: ReasonRedirectRefused, status: 301}},
		{"307", 307, nil, outcome{state: DeliveryDead, reason: ReasonRedirectRefused, status: 307}},
		{"400", 400, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 400}},
		{"410", 410, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 410}},
		{"408", 408, nil, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 408}},
		{"429", 429, nil, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 429}},
		{"500", 500, nil, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 500}},
		{"599", 599, nil, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 599}},
		{"600", 600, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected}},
		{"101", 101, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 101}},
		{"transport", 0, errors.New("connection reset"), outcome{retry: true, reason: ReasonReceiverUnavailable}},
		{"address refused", 0, refused, outcome{state: DeliveryDead, reason: ReasonAddressRefused}},
	} {
		if got := classify(c.status, c.err); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func unitEvent(t *testing.T, tenant, eventType string) *platformv1.PlatformCloudEventV1 {
	t.Helper()
	data, err := structpb.NewStruct(map[string]any{"state": "engaged"})
	if err != nil {
		t.Fatal(err)
	}
	return &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: "01999999-0000-7000-8000-0000000002a1",
		Source: "urn:pingalert:agentguard:platform:kill", Type: eventType, Subject: "kill-1", Time: "2026-12-02T09:00:00Z",
		Datacontenttype: "application/json", Dataschema: "https://schemas.agentguard.pingalert.io/v1/kill-event.json",
		Tenantid: tenant, Idempotencykey: "kill:1", Traceparent: "00-" + unitTrace + "-" + unitSpan + "-01", Data: data}
}

// TestParseStoredDeliveryEvent (F8): only a valid CloudEvent of the bound tenant and the fanned-out type
// is sent.
func TestParseStoredDeliveryEvent(t *testing.T) {
	good, err := protojson.Marshal(unitEvent(t, unitTenantA, "platform.kill.engaged"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseStored(good, unitTenantA, "platform.kill.engaged"); err != nil {
		t.Fatalf("valid event refused: %v", err)
	}
	if _, err := parseStored(good, unitTenantB, "platform.kill.engaged"); err == nil {
		t.Error("another tenant's event accepted")
	}
	if _, err := parseStored(good, unitTenantA, "agp.approval.requested"); err == nil {
		t.Error("an event of another type accepted")
	}
	if _, err := parseStored([]byte(`{`), unitTenantA, "platform.kill.engaged"); err == nil {
		t.Error("malformed payload accepted")
	}
	bad := unitEvent(t, unitTenantA, "platform.kill.engaged")
	bad.Dataschema = "http://schemas.agentguard.pingalert.io/v1/kill-event.json"
	raw, err := protojson.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseStored(raw, unitTenantA, "platform.kill.engaged"); err == nil {
		t.Error("an event the CloudEvent contract refuses accepted")
	}
}

// TestDeliverySendSigned (F4, F5): the POST carries the CloudEvent, the delivery id and an X-Ent-*
// signature that archive.VerifySignature accepts with the subscription's secret and refuses with another;
// a redirect is returned, never followed, whatever the client says.
func TestDeliverySendSigned(t *testing.T) {
	var got struct {
		header http.Header
		body   []byte
	}
	followed := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		got.header = r.Header.Clone()
		got.body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		followed++
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	d := Deliverer{Client: &http.Client{Timeout: 5 * time.Second}, Now: func() time.Time { return unitSendTime },
		Nonce: func() (string, error) { return unitNonce, nil }}
	body := []byte(`{"specversion":"1.0"}`)
	status, err := d.send(context.Background(), server.URL+"/hook", unitDeliveryID, []byte(unitSigningKey), body)
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("send: %d %v", status, err)
	}
	if string(got.body) != string(body) {
		t.Errorf("body %q", got.body)
	}
	// The known answer a receiver built to the operator document checks against, computed independently of
	// archive.Sign: HMAC-SHA256, keyed by unitSigningKey, over
	// 1796202000.0123456789abcdef0123456789abcdef.{"specversion":"1.0"} (timestamp, nonce, body, joined by dots).
	for name, want := range map[string]string{
		"Content-Type": "application/cloudevents+json", HeaderDeliveryID: unitDeliveryID,
		archive.HeaderTimestamp: "1796202000", archive.HeaderNonce: unitNonce,
		archive.HeaderSignature: "v1=75364531c0a347dd33c4abfec6e2a4f5817ae2484eb650584e1f8ab9a238d1cf",
	} {
		if got.header.Get(name) != want {
			t.Errorf("header %s = %q, want %q", name, got.header.Get(name), want)
		}
	}
	if err := archive.VerifySignature([]byte(unitSigningKey), got.header, got.body, unitSendTime, time.Minute, nil); err != nil {
		t.Errorf("the receiver's check refused the signature: %v", err)
	}
	if err := archive.VerifySignature([]byte("placeholder-other-key"), got.header, got.body, unitSendTime, time.Minute, nil); err == nil {
		t.Error("the signature verifies under another key")
	}
	if strings.Contains(fmt.Sprint(got.header), unitSigningKey) {
		t.Error("the secret is in a header")
	}
	status, err = d.send(context.Background(), server.URL+"/moved", unitDeliveryID, []byte(unitSigningKey), body)
	if err != nil || status != http.StatusFound || followed != 0 {
		t.Fatalf("redirect: %d %v followed=%d", status, err, followed)
	}
}

// TestDelivererGuards (F11, F12): a cycle needs a tenant and its dependencies, the allow-list among them,
// before any database work: without an allow-list nothing is taken up (every delivery would end dead).
func TestDelivererGuards(t *testing.T) {
	if _, err := (Deliverer{}).Cycle(context.Background()); err == nil {
		t.Error("a cycle without a tenant ran")
	}
	if _, err := (Deliverer{}).Cycle(unitCtx(t, "admin", "", false)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a cycle without a database: %v", err)
	}
	var dials atomic.Int32
	db := sql.OpenDB(refusingConnector{dials: &dials})
	defer db.Close()
	d := Deliverer{DB: db, Client: &http.Client{}, Secrets: mapSecrets{}}
	if _, err := d.Cycle(unitCtx(t, "admin", "", false)); !errors.Is(err, ErrUnavailable) || dials.Load() != 0 {
		t.Errorf("a cycle without an allow-list: %v, database dials %d", err, dials.Load())
	}
}

// TestDeliverySendDeadline (F17): an attempt ends at the Deliverer's deadline whatever the client allows,
// and a receiver that does not answer in time is retried.
func TestDeliverySendDeadline(t *testing.T) {
	if got := (Deliverer{}).timeout(); got != 10*time.Second {
		t.Errorf("default deadline %v", got)
	}
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // answers after 2 s at most
		case <-release:
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	defer close(release)
	d := Deliverer{Client: &http.Client{}, Timeout: 200 * time.Millisecond}
	start := time.Now()
	status, err := d.send(context.Background(), server.URL, unitDeliveryID, []byte(unitSigningKey), []byte(`{}`))
	if elapsed := time.Since(start); err == nil || elapsed > time.Second {
		t.Fatalf("send past the deadline: %d %v after %v", status, err, elapsed)
	}
	if o := classify(status, err); !o.retry || o.reason != ReasonReceiverUnavailable {
		t.Errorf("a receiver past the deadline: %+v", o)
	}
}

// TestDeliveryHandlerGuards (F2, F10, F12, F13): the deliveries and replay routes refuse before the
// database: the pack, the roles, the key, the query and the ids. The Service has no database, so a request
// that passes every guard is 503.
func TestDeliveryHandlerGuards(t *testing.T) {
	packOn := false
	svc := NewService(nil, WithPack(func(context.Context) bool { return packOn }), WithEgress(allowList(t, false, "hooks.example.com:443")))
	h := NewHandler(svc)
	expect := func(name string, got answer, status int, code string) {
		t.Helper()
		if got.status != status || got.code != code || len(got.details) != 0 {
			t.Errorf("%s: %d %s %v, want %d %s", name, got.status, got.code, got.details, status, code)
		}
	}
	deliveries := "/v1/event-subscriptions/" + unitSubID + "/deliveries"
	replayPath := "/v1/event-subscriptions/" + unitSubID + "/replay?from_cursor=" + unitDeliveryID
	const (
		notFound = "ERROR_CODE_V1_NOT_FOUND"
		denied   = "ERROR_CODE_V1_PERMISSION_DENIED"
		invalid  = "ERROR_CODE_V1_INVALID_ARGUMENT"
		down     = "ERROR_CODE_V1_UNAVAILABLE"
	)
	admin := unitCtx(t, "admin", "k1", true)
	expect("pack off deliveries", serve(t, h, admin, "GET", deliveries, ""), 404, notFound)
	expect("pack off replay", serve(t, h, admin, "POST", replayPath, ""), 404, notFound)
	if _, err := svc.Deliveries(admin, unitSubID, DeliveryQuery{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Deliveries: %v", err)
	}
	if _, err := svc.Replay(admin, unitSubID, unitDeliveryID); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Replay: %v", err)
	}
	packOn = true

	operator := unitCtx(t, "operator", "k1", true)
	auditor := unitCtx(t, "auditor", "k1", true)
	expect("operator deliveries", serve(t, h, operator, "GET", deliveries, ""), 403, denied)
	expect("operator replay", serve(t, h, operator, "POST", replayPath, ""), 403, denied)
	expect("auditor replay", serve(t, h, auditor, "POST", replayPath, ""), 403, denied)
	expect("auditor deliveries", serve(t, h, auditor, "GET", deliveries, ""), 503, down)
	expect("empty key replay", serve(t, h, unitCtx(t, "admin", "", true), "POST", replayPath, ""), 400, invalid)

	expect("deliveries other query", serve(t, h, admin, "GET", deliveries+"?x=1", ""), 400, invalid)
	expect("deliveries after and more", serve(t, h, admin, "GET", deliveries+"?after="+unitDeliveryID+"&x=1", ""), 400, invalid)
	expect("deliveries after twice", serve(t, h, admin, "GET", deliveries+"?after="+unitDeliveryID+"&after="+unitDeliveryID, ""), 400, invalid)
	expect("deliveries malformed after", serve(t, h, admin, "GET", deliveries+"?after=not-a-uuid", ""), 400, invalid)
	expect("deliveries malformed id", serve(t, h, admin, "GET", "/v1/event-subscriptions/not-a-uuid/deliveries", ""), 404, notFound)
	expect("replay no cursor", serve(t, h, admin, "POST", "/v1/event-subscriptions/"+unitSubID+"/replay", ""), 400, invalid)
	expect("replay empty cursor", serve(t, h, admin, "POST", "/v1/event-subscriptions/"+unitSubID+"/replay?from_cursor=", ""), 400, invalid)
	expect("replay malformed cursor", serve(t, h, admin, "POST", "/v1/event-subscriptions/"+unitSubID+"/replay?from_cursor=x", ""), 400, invalid)
	expect("replay other query", serve(t, h, admin, "POST", replayPath+"&x=1", ""), 400, invalid)
	expect("replay malformed id", serve(t, h, admin, "POST", "/v1/event-subscriptions/not-a-uuid/replay?from_cursor="+unitDeliveryID, ""), 404, notFound)

	expect("deliveries", serve(t, h, admin, "GET", deliveries, ""), 503, down)
	expect("deliveries after", serve(t, h, admin, "GET", deliveries+"?after="+unitDeliveryID, ""), 503, down)
	expect("replay", serve(t, h, admin, "POST", replayPath, ""), 503, down)
}
