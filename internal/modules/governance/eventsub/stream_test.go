package eventsub

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestValidateCreateStream: format ocsf is the audit stream and the stream is ocsf, alone in its
// subscription; format cloudevents never names the stream type.
func TestValidateCreateStream(t *testing.T) {
	egress := allowList(t, false, "hooks.example.com:443")
	input := func(format string, types ...string) CreateInput {
		in := CreateInput{EventTypes: &types, Endpoint: strp("https://hooks.example.com/ent"), SecretRef: strp("hooks-signing")}
		if format != "" {
			in.Format = &format
		}
		return in
	}
	got, err := validateCreate(unitTenantA, egress, input("ocsf", "platform.audit.recorded"))
	if err != nil || got.Format != FormatOCSF || len(got.EventTypes) != 1 || got.EventTypes[0] != "platform.audit.recorded" {
		t.Fatalf("the audit stream: %+v %v", got, err)
	}
	for name, in := range map[string]CreateInput{
		"ocsf of another type":         input("ocsf", "platform.kill.engaged"),
		"ocsf with another type":       input("ocsf", "platform.audit.recorded", "platform.kill.engaged"),
		"cloudevents of the stream":    input("cloudevents", "platform.audit.recorded"),
		"default format of the stream": input("", "platform.audit.recorded"),
		"cloudevents with the stream":  input("", "platform.kill.engaged", "platform.audit.recorded"),
		"unknown format":               input("avro", "platform.kill.engaged"),
	} {
		if _, err := validateCreate(unitTenantA, egress, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := validateCreate(unitTenantA, egress, input("cloudevents", "platform.kill.engaged")); err != nil {
		t.Errorf("an explicit cloudevents subscription: %v", err)
	}
}

// TestStreamGuards: a stream cycle needs a tenant and every dependency, and touches no database
// without them.
func TestStreamGuards(t *testing.T) {
	if _, err := (Deliverer{}).Stream(context.Background()); err == nil {
		t.Error("a stream cycle without a tenant ran")
	}
	if _, err := (Deliverer{}).Stream(unitCtx(t, "admin", "", false)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a stream cycle without a database: %v", err)
	}
	var dials atomic.Int32
	db := sql.OpenDB(refusingConnector{dials: &dials})
	defer db.Close()
	for name, d := range map[string]Deliverer{
		"no allow-list": {DB: db, Client: &http.Client{}, Secrets: mapSecrets{}},
		"no client":     {DB: db, Secrets: mapSecrets{}, Egress: allowList(t, false, "hooks.example.com:443")},
		"no secrets":    {DB: db, Client: &http.Client{}, Egress: allowList(t, false, "hooks.example.com:443")},
	} {
		if _, err := d.Stream(unitCtx(t, "admin", "", false)); !errors.Is(err, ErrUnavailable) || dials.Load() != 0 {
			t.Errorf("%s: %v, database dials %d", name, err, dials.Load())
		}
	}
	d := Deliverer{DB: db, Client: &http.Client{}, Secrets: mapSecrets{}, Egress: allowList(t, false, "hooks.example.com:443")}
	if _, err := d.Stream(unitCtx(t, "admin", "", false)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a database that refuses: %v", err)
	}
}

// TestStreamHandlerGuards (S3): the two stream routes answer 404 with the pack off, refuse a role without
// the capability, a write without a key, any other query and a malformed id or event before the database.
func TestStreamHandlerGuards(t *testing.T) {
	packOn := false
	svc := NewService(nil, WithPack(func(context.Context) bool { return packOn }), WithEgress(allowList(t, false, "hooks.example.com:443")))
	h := NewHandler(svc)
	expect := func(name string, got answer, status int, code string) {
		t.Helper()
		if got.status != status || got.code != code || len(got.details) != 0 {
			t.Errorf("%s: %d %s %v, want %d %s", name, got.status, got.code, got.details, status, code)
		}
	}
	stream := "/v1/event-subscriptions/" + unitSubID + "/stream"
	resume := stream + "/resume"
	const (
		notFound = "ERROR_CODE_V1_NOT_FOUND"
		denied   = "ERROR_CODE_V1_PERMISSION_DENIED"
		invalid  = "ERROR_CODE_V1_INVALID_ARGUMENT"
		down     = "ERROR_CODE_V1_UNAVAILABLE"
	)
	admin := unitCtx(t, "admin", "k1", true)
	expect("pack off stream", serve(t, h, admin, "GET", stream, ""), 404, notFound)
	expect("pack off resume", serve(t, h, admin, "POST", resume, ""), 404, notFound)
	packOn = true
	operator := unitCtx(t, "operator", "k1", true)
	auditor := unitCtx(t, "auditor", "k1", true)
	expect("operator stream", serve(t, h, operator, "GET", stream, ""), 403, denied)
	expect("operator resume", serve(t, h, operator, "POST", resume, ""), 403, denied)
	expect("auditor resume", serve(t, h, auditor, "POST", resume, ""), 403, denied)
	expect("auditor stream", serve(t, h, auditor, "GET", stream, ""), 503, down)
	expect("empty key resume", serve(t, h, unitCtx(t, "admin", "", true), "POST", resume, ""), 400, invalid)
	expect("stream query", serve(t, h, admin, "GET", stream+"?x=1", ""), 400, invalid)
	expect("resume other query", serve(t, h, admin, "POST", resume+"?x=1", ""), 400, invalid)
	expect("resume event twice", serve(t, h, admin, "POST", resume+"?from_event="+unitDeliveryID+"&from_event="+unitDeliveryID, ""), 400, invalid)
	expect("resume malformed event", serve(t, h, admin, "POST", resume+"?from_event=x", ""), 400, invalid)
	expect("stream malformed id", serve(t, h, admin, "GET", "/v1/event-subscriptions/not-a-uuid/stream", ""), 404, notFound)
	expect("resume malformed id", serve(t, h, admin, "POST", "/v1/event-subscriptions/not-a-uuid/stream/resume", ""), 404, notFound)
	expect("stream", serve(t, h, admin, "GET", stream, ""), 503, down)
	expect("resume", serve(t, h, admin, "POST", resume, ""), 503, down)
	expect("resume from an event", serve(t, h, admin, "POST", resume+"?from_event="+unitDeliveryID, ""), 503, down)
}

// TestStreamBackoffBelowSendDeadline: a leased batch is not due again before its send has ended, so
// one stream never has two batches in flight.
func TestStreamBackoffBelowSendDeadline(t *testing.T) {
	if DeliveryBackoff(1) <= (Deliverer{}).timeout() {
		t.Fatalf("first backoff %v is not above the send deadline %v", DeliveryBackoff(1), (Deliverer{}).timeout())
	}
	if streamRead < 1 || streamRounds < 1 || maxStreamBody < 64<<10 {
		t.Fatalf("stream bounds %d %d %d", streamRead, streamRounds, maxStreamBody)
	}
}

// TestStreamPostDeadline: one stream POST ends at the attempt deadline and a receiver past it is
// retried, so a leased batch's send is over before its lease delay ends (F19).
func TestStreamPostDeadline(t *testing.T) {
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
	status, err := d.post(context.Background(), server.URL, []byte(unitSigningKey), []byte(`{}`))
	if elapsed := time.Since(start); err == nil || elapsed > time.Second {
		t.Fatalf("post past the deadline: %d %v after %v", status, err, elapsed)
	}
	if o := classify(status, err); !o.retry || o.reason != ReasonReceiverUnavailable {
		t.Errorf("a receiver past the deadline: %+v", o)
	}
}
