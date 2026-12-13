//go:build integration

// integration tests: the service listener over real mutual TLS 1.3 with the
// recorded-SVID fixture (a runtime-minted test CA as the trust bundle and leaf SVIDs,
// precedent) and, for the admitted calls, the composed control API over real Postgres. Run
// through dockertest.sh (plan command 3).

package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"
)

// TestServiceListenerRejects: wrong trust domain, unlisted path, expired, not-yet-valid,
// unlisted ID and malformed SVIDs never complete the handshake, and each refusal is counted
// under its bounded reason; an allowlisted SVID completes it.
func TestServiceListenerRejects(t *testing.T) {
	f := newSvcFixture(t, svcOptions{})
	f.ents.set(tenantA, "agp.core", "enabled")
	now := time.Now()
	cases := []struct {
		name, reason string
		leaf         func() *testsvid.Minted
	}{
		{"wrong_trust_domain", "trust_domain", func() *testsvid.Minted {
			return f.leaf(t, f.other, testsvid.Leaf{ID: "spiffe://other.agent-guard.invalid/ns/platform/sa/worker-temporal"})
		}},
		{"wrong_path", "not_allowed", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{ID: "spiffe://platform.agent-guard.invalid/ns/tenant-a/sa/worker-temporal"})
		}},
		{"expired", "expired", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{ID: workerID, NotBefore: now.Add(-30 * time.Minute), NotAfter: now.Add(-20 * time.Minute)})
		}},
		{"not_yet_valid", "expired", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{ID: workerID, NotBefore: now.Add(20 * time.Minute), NotAfter: now.Add(30 * time.Minute)})
		}},
		// an ID that extends the allowlisted worker ID by a path segment (or by
		// characters on its last segment) is not the worker: matching is exact, never a prefix.
		{"prefix_extended_segment", "not_allowed", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{ID: workerID + "/extra"})
		}},
		{"prefix_extended_suffix", "not_allowed", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{ID: workerID + "-2"})
		}},
		{"unlisted", "not_allowed", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{ID: toolGwID})
		}},
		{"malformed", "malformed", func() *testsvid.Minted {
			return f.leaf(t, f.ca, testsvid.Leaf{URIs: []string{workerID, toolGwID}})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := metricValue(t, f.d.metrics, "control_api_service_handshake_refusals_total", "reason", tc.reason)
			got, err := f.call(t, f.client(t, tc.leaf(), nil), http.MethodGet, goldPolicyOf, tenantHeader(tenantA))
			if err == nil {
				t.Fatalf("%s served: %+v", tc.name, got)
			}
			waitRefusal(t, f.d, tc.reason, before+1)
		})
	}
	t.Run("listed", func(t *testing.T) {
		got, err := f.call(t, f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil), http.MethodGet, goldPolicyOf, tenantHeader(tenantA))
		if err != nil || got.code != http.StatusServiceUnavailable { // fake DB: the audit write fails closed
			t.Fatalf("listed = %+v %v", got, err)
		}
	})
}
