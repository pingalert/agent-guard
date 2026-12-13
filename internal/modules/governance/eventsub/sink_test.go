package eventsub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/siemsink"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

// TestValidateCreateSink: sentinel and secops are audit streams like ocsf: platform.audit.recorded alone,
// and their endpoint is an https origin on the allow-list, with no path.
func TestValidateCreateSink(t *testing.T) {
	egress := allowList(t, false, "ingest.example.com:443")
	input := func(format, endpoint string, types ...string) CreateInput {
		return CreateInput{EventTypes: &types, Endpoint: &endpoint, SecretRef: strp("sentinel-app"), Format: &format}
	}
	for _, format := range []string{FormatSentinel, FormatSecOps} {
		got, err := validateCreate(unitTenantA, egress, input(format, "https://ingest.example.com", "platform.audit.recorded"))
		if err != nil || got.Format != format || got.Endpoint != "https://ingest.example.com" {
			t.Fatalf("%s stream: %+v %v", format, got, err)
		}
		for name, in := range map[string]CreateInput{
			"another type":     input(format, "https://ingest.example.com", "platform.kill.engaged"),
			"with another":     input(format, "https://ingest.example.com", "platform.audit.recorded", "platform.kill.engaged"),
			"a path":           input(format, "https://ingest.example.com/dataCollectionRules", "platform.audit.recorded"),
			"a trailing slash": input(format, "https://ingest.example.com/", "platform.audit.recorded"),
		} {
			if _, err := validateCreate(unitTenantA, egress, in); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s %s: err = %v, want ErrInvalid", format, name, err)
			}
		}
		if _, err := validateCreate(unitTenantA, egress, input(format, "https://other.example.com", "platform.audit.recorded")); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Errorf("%s off the allow-list: %v", format, err)
		}
	}
	if _, err := validateCreate(unitTenantA, egress, input("splunk", "https://ingest.example.com", "platform.audit.recorded")); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown sink: %v", err)
	}
	if !streamFormat(FormatOCSF) || !streamFormat(FormatSentinel) || !streamFormat(FormatSecOps) || streamFormat(FormatCloudEvents) ||
		sinkFormat(FormatOCSF) || !sinkFormat(FormatSentinel) || !sinkFormat(FormatSecOps) {
		t.Fatal("stream and sink formats")
	}
}

// TestClassifySink: what each sink result does to the stream: an unusable document waits, a refused
// endpoint or token host halts, the token endpoint's status is judged as an ingestion status.
func TestClassifySink(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		err    error
		want   outcome
	}{
		{"delivered", 204, nil, outcome{state: DeliveryDelivered, status: 204}},
		{"document", 0, siemsink.ErrCredentials, outcome{retry: true, reason: ReasonSecretUnavailable}},
		{"refused", 0, siemsink.ErrRefused, outcome{state: DeliveryDead, reason: ReasonEndpointRefused}},
		{"invalid", 0, siemsink.ErrInvalid, outcome{state: DeliveryDead, reason: ReasonInvalidEvent}},
		{"token 401", 401, siemsink.ErrTokenStatus, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 401}},
		{"token 400", 400, siemsink.ErrTokenStatus, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 400}},
		{"token 429", 429, siemsink.ErrTokenStatus, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 429}},
		{"token 503", 503, siemsink.ErrTokenStatus, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 503}},
		{"token redirect", 302, siemsink.ErrTokenStatus, outcome{state: DeliveryDead, reason: ReasonRedirectRefused, status: 302}},
		{"token unusable", 200, siemsink.ErrTokenUnavailable, outcome{retry: true, reason: ReasonReceiverUnavailable}},
		{"token address", 0, fmt.Errorf("%w: %w", siemsink.ErrTokenUnavailable, ErrAddressRefused), outcome{state: DeliveryDead, reason: ReasonAddressRefused}},
		{"ingest 401", 401, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 401}},
		{"ingest 403", 403, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 403}},
		{"ingest redirect", 302, nil, outcome{state: DeliveryDead, reason: ReasonRedirectRefused, status: 302}},
		{"ingest 413", 413, nil, outcome{state: DeliveryDead, reason: ReasonReceiverRejected, status: 413}},
		{"ingest 429", 429, nil, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 429}},
		{"ingest 500", 500, nil, outcome{retry: true, reason: ReasonReceiverUnavailable, status: 500}},
	} {
		if got := classifySink(c.status, c.err); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestSinkAttemptDeadline: a sink attempt ends at the attempt deadline, token request included, and
// is retried; a missing document is retried without a request.
func TestSinkAttemptDeadline(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // answers after 2 s at most
		case <-release:
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	defer close(release)
	ref, _ := SecretRef(unitTenantA, "sentinel-app")
	doc := `{"tenant_id":"00000000-0000-4000-8000-000000000001","client_id":"00000000-0000-4000-8000-000000000002",` +
		`"client_secret":"placeholder-client-secret","dcr_immutable_id":"dcr-0123456789abcdef0123456789abcdef","stream_name":"Custom-A_CL"}`
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	d := Deliverer{Client: &http.Client{Transport: transport}, Secrets: mapSecrets{ref: doc}, Egress: allowList(t, false, "login.example.com:443"),
		Timeout: 200 * time.Millisecond, Sinks: siemsink.Options{EntraAuthority: "https://login.example.com"}}
	records, err := archive.OCSFRecordsFrom(unitTenantA, []archive.TrailItem{{Sequence: 1, ID: unitDeliveryID,
		OccurredAt: "2026-12-04T09:00:00Z", Action: "agp.event_subscription.create", Resource: "event_subscription", Outcome: "success"}})
	if err != nil {
		t.Fatal(err)
	}
	sub := Subscription{Format: FormatSentinel, Endpoint: "https://ingest.example.com", SecretRef: ref}
	start := time.Now()
	o, _ := d.attemptSink(context.Background(), sub, records)
	if elapsed := time.Since(start); elapsed > time.Second || !o.retry || o.reason != ReasonReceiverUnavailable {
		t.Fatalf("a token endpoint past the deadline: %+v after %v", o, elapsed)
	}
	sub.SecretRef, _ = SecretRef(unitTenantA, "missing")
	if o, n := d.attemptSink(context.Background(), sub, records); !o.retry || o.reason != ReasonSecretUnavailable || n != 0 {
		t.Fatalf("a missing document: %+v %d", o, n)
	}
}
