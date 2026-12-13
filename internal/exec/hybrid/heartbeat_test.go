package hybrid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestHeartbeatPushBounded (unit test required by plan command 6): both the retry count and
// the push rate are bounded. An always-failing control endpoint is attempted exactly
// MaxRetries+1 times, never more; a heartbeat that arrives before MinInterval has elapsed
// since the last successful push is refused without reaching the network at all; and a
// heartbeat missing a required field is rejected before any network call (presence-checked,
// never silently zero-valued). Runs over a real mTLS handshake.
func TestHeartbeatPushBounded(t *testing.T) {
	var calls atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	h := newMTLSHarness(t, handler)

	pusher := &HTTPHeartbeatPusher{Client: h.client, Endpoint: h.server.URL, MaxRetries: 2, RetryBackoff: time.Millisecond, MinInterval: time.Hour}
	hb := Heartbeat{DataplaneID: "dp-1", SentAt: time.Now(), BundleDigest: "sha256:aaa", KillSnapshotDigest: "sha256:bbb"}
	err := pusher.Push(context.Background(), hb)
	if err == nil || !errors.Is(err, ErrHeartbeatFailed) {
		t.Fatalf("push over an always-failing server = %v, want ErrHeartbeatFailed", err)
	}
	if got := calls.Load(); got != 3 { // MaxRetries+1, bounded
		t.Fatalf("attempts = %d, want 3 (bounded to MaxRetries+1)", got)
	}

	// Presence-checked validation: a missing field is rejected before any network call.
	calls.Store(0)
	bad := hb
	bad.BundleDigest = ""
	if err = pusher.Push(context.Background(), bad); !errors.Is(err, ErrHeartbeatInvalid) {
		t.Fatalf("missing bundle_digest = %v, want ErrHeartbeatInvalid", err)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid heartbeat reached the network")
	}

	// Bounded push rate: a second push against a now-healthy server, too soon after the
	// first successful one, is refused without a network call.
	calls.Store(0)
	healthyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	healthy := newMTLSHarness(t, healthyHandler)
	rated := &HTTPHeartbeatPusher{Client: healthy.client, Endpoint: healthy.server.URL, MinInterval: time.Hour}
	first := Heartbeat{DataplaneID: "dp-1", SentAt: time.Now(), BundleDigest: "sha256:aaa", KillSnapshotDigest: "sha256:bbb"}
	if err = rated.Push(context.Background(), first); err != nil {
		t.Fatalf("first push: %v", err)
	}
	tooSoon := first
	tooSoon.SentAt = first.SentAt.Add(time.Minute)
	if err = rated.Push(context.Background(), tooSoon); !errors.Is(err, ErrHeartbeatTooSoon) {
		t.Fatalf("too-soon push = %v, want ErrHeartbeatTooSoon", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("too-soon push reached the network: calls=%d", calls.Load())
	}
}

// TestHeartbeatNotConfiguredFailsClosed: a pusher missing a required field never reaches
// the network.
func TestHeartbeatNotConfiguredFailsClosed(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer server.Close()
	hb := Heartbeat{DataplaneID: "dp", SentAt: time.Now(), BundleDigest: "d", KillSnapshotDigest: "k"}
	cases := []*HTTPHeartbeatPusher{
		{Endpoint: server.URL},
		{Client: server.Client()},
	}
	for i, p := range cases {
		if err := p.Push(context.Background(), hb); !errors.Is(err, ErrHeartbeatNotConfigured) {
			t.Fatalf("case %d: err = %v, want ErrHeartbeatNotConfigured", i, err)
		}
	}
	if hits != 0 {
		t.Fatalf("unconfigured pusher reached the network: %d hits", hits)
	}
}

// TestHeartbeatIdempotencyKeyMatchesFragment: the client follows its own
// OpenAPI contract (api/openapi/fragments/p5-hybrid.yaml requires Idempotency-Key on both
// routes) -- the header is present, deterministic for one logical heartbeat (the same value
// on every retry of one Push call), and no undocumented tenant header is sent; tenant
// identity comes from the mTLS client certificate, never a header.
func TestHeartbeatIdempotencyKeyMatchesFragment(t *testing.T) {
	var keys []string
	var sawTenantHeader bool
	attempt := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if r.Header.Get("X-Agent-Guard-Tenant-ID") != "" {
			sawTenantHeader = true
		}
		attempt++
		if attempt == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // force one retry
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	h := newMTLSHarness(t, handler)
	pusher := &HTTPHeartbeatPusher{Client: h.client, Endpoint: h.server.URL, MaxRetries: 1, RetryBackoff: time.Millisecond}
	hb := Heartbeat{DataplaneID: "dp-1", SentAt: time.Now(), BundleDigest: "sha256:aaa", KillSnapshotDigest: "sha256:bbb"}
	if err := pusher.Push(context.Background(), hb); err != nil {
		t.Fatalf("push: %v", err)
	}
	if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
		t.Fatalf("Idempotency-Key across retries = %v, want two identical non-empty values", keys)
	}
	if keys[0] != hb.DataplaneID+":"+hb.SentAt.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("Idempotency-Key = %q, want a deterministic dataplane_id:sent_at key", keys[0])
	}
	if sawTenantHeader {
		t.Fatal("undocumented X-Agent-Guard-Tenant-ID header sent; tenant must come from the mTLS client certificate")
	}

	// A different heartbeat instant yields a different key (never reused across logical
	// heartbeats, only across retries of the same one).
	keys = nil
	attempt = 1 // skip the forced retry this time
	next := Heartbeat{DataplaneID: "dp-1", SentAt: hb.SentAt.Add(time.Minute), BundleDigest: "sha256:aaa", KillSnapshotDigest: "sha256:bbb"}
	if err := pusher.Push(context.Background(), next); err != nil {
		t.Fatalf("second push: %v", err)
	}
	if len(keys) != 1 || keys[0] == hb.DataplaneID+":"+hb.SentAt.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("second heartbeat reused the first's key: %v", keys)
	}
}

// TestPayloadLocalOmitsPayloadBytes (unit test required by plan command 6; controller note:
// payload-local mode must never send payload bytes to the control plane -- "test it"):
// PayloadLocalSyncer.Sync sends only the declared metadata fields; the raw request body
// never contains the payload bytes even as a substring, and an undeclared metadata key is
// refused before any request is sent. Runs over a real mTLS handshake.
func TestPayloadLocalOmitsPayloadBytes(t *testing.T) {
	const payloadMarker = "TOP-SECRET-PAYLOAD-BYTES-MUST-NEVER-LEAVE-THE-DATA-PLANE"
	var bodies [][]byte
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		w.WriteHeader(http.StatusOK)
	})
	h := newMTLSHarness(t, handler)

	rec := PayloadLocalRecord{
		RecordID: "rec-1",
		Metadata: map[string]json.RawMessage{"control_metadata": json.RawMessage(`{"status":"ready"}`)},
		Payload:  []byte(payloadMarker),
	}
	syncer := &PayloadLocalSyncer{Client: h.client, Endpoint: h.server.URL, PayloadLocal: true}
	if err := syncer.Sync(context.Background(), rec); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if len(bodies) != 1 {
		t.Fatalf("expected exactly one request, got %d", len(bodies))
	}
	if bytes.Contains(bodies[0], []byte(payloadMarker)) {
		t.Fatal("payload bytes reached the request sent to control")
	}
	if !bytes.Contains(bodies[0], []byte("control_metadata")) {
		t.Fatal("declared metadata field missing from the request")
	}

	// An undeclared field is refused before any request is sent (fail closed).
	bad := rec
	bad.Metadata = map[string]json.RawMessage{"payloads": json.RawMessage(`"nope"`)}
	before := len(bodies)
	if err := syncer.Sync(context.Background(), bad); !errors.Is(err, ErrPayloadFieldNotDeclared) {
		t.Fatalf("undeclared field = %v, want ErrPayloadFieldNotDeclared", err)
	}
	if len(bodies) != before {
		t.Fatal("undeclared-field sync reached the network")
	}

	// PayloadLocal false refuses to run (this syncer's only path is payload-local).
	before = len(bodies)
	syncer.PayloadLocal = false
	if err := syncer.Sync(context.Background(), rec); !errors.Is(err, ErrPayloadLocalDisabled) {
		t.Fatalf("PayloadLocal=false = %v, want ErrPayloadLocalDisabled", err)
	}
	if len(bodies) != before {
		t.Fatal("PayloadLocal=false sync reached the network")
	}
}

// TestHeartbeatGateAppliesAtCallSite: a mutant that deletes the
// requireMTLSClient call from Push would let a bare, default *http.Client complete a plain
// HTTP round trip to an http:// endpoint. Proves the gate actually runs at this call site.
func TestHeartbeatGateAppliesAtCallSite(t *testing.T) {
	var hits atomic.Int64
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plaintext.Close()
	pusher := &HTTPHeartbeatPusher{Client: &http.Client{}, Endpoint: plaintext.URL}
	hb := Heartbeat{DataplaneID: "dp", SentAt: time.Now(), BundleDigest: "d", KillSnapshotDigest: "k"}
	if err := pusher.Push(context.Background(), hb); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("err = %v, want ErrMTLSRequired", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("plaintext server received %d requests, want 0 (the mTLS gate must run before any request)", hits.Load())
	}
}

// TestPayloadLocalGateAppliesAtCallSite: a mutant that deletes the
// requireMTLSClient call from Sync would let a bare, default *http.Client complete a plain
// HTTP round trip to an http:// endpoint. Proves the gate actually runs at this call site.
func TestPayloadLocalGateAppliesAtCallSite(t *testing.T) {
	var hits atomic.Int64
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plaintext.Close()
	syncer := &PayloadLocalSyncer{Client: &http.Client{}, Endpoint: plaintext.URL, PayloadLocal: true}
	rec := PayloadLocalRecord{RecordID: "rec-1", Metadata: map[string]json.RawMessage{"control_metadata": json.RawMessage(`{}`)}}
	if err := syncer.Sync(context.Background(), rec); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("err = %v, want ErrMTLSRequired", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("plaintext server received %d requests, want 0 (the mTLS gate must run before any request)", hits.Load())
	}
}
