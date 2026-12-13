//go:build integration

package main

// (NT7) over PostgreSQL 18.6 as the RLS-bound app role: the data plane's real
// mTLS client (internal/exec/hybrid.NewMTLSClient) reaches POST /v1/hybrid/work-results over the
// control API's real data-plane listener (dataplaneTLSConfig, dataplaneGuard, dataplaneMux with
// the mounted hybrid.NewResultHandler). The route's only kinds left with the data plane (
//): it stays mounted with a refusing port, answers every item with the identity 404 and
// stores and audits nothing.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type resultReply struct {
	code int
	body string
}

// postResult posts one result with the data plane's mTLS client.
func (h *hybridLis) postResult(t *testing.T, c *http.Client, body, key string) resultReply {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/hybrid/work-results", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("post result: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resultReply{resp.StatusCode, string(raw)}
}

// seedEvalItem writes a dep.eval.grade item with its descriptor as the eval producer stored it
// before the split (admin role; Enqueue refuses descriptors now).
func (h *hybridLis) seedEvalItem(t *testing.T, tenant, dp, id string) {
	t.Helper()
	if _, err := h.admin.Exec(`INSERT INTO hybrid_work_items (tenant_id, id, dataplane_id, capability, environment, issued_at, descriptor, expires_at)
		VALUES ($1, $2, $3, 'dep.eval.grade', 'hybrid-dp', now(), '{"kind":"grade"}'::jsonb, now() + interval '1 hour')`, tenant, id, dp); err != nil {
		t.Fatal(err)
	}
}

func resultBody(dp, item, outcome, reason string) string {
	m := map[string]any{"dataplane_id": dp, "item_id": item, "outcome": outcome, "scores": []any{}}
	if reason != "" {
		m["failure_reason"] = reason
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

func (h *hybridLis) resultState(t *testing.T) (int, int) {
	t.Helper()
	return countRows(t, h.admin, `SELECT count(*) FROM hybrid_work_results`),
		countRows(t, h.admin, `SELECT count(*) FROM audit_events WHERE resource IN ('hybrid_work_results', 'hybrid_run_outcomes')`)
}

// TestResultRouteRefusesEveryItem (F13 end to end): items the data plane pulled (a pre-split
// dep.eval.grade item and a plain item) are answered 404, byte-identical to an unknown item and
// to another tenant's certificate; nothing is stored or audited. (The replay of a result stored
// before the split is internal/modules/governance/hybrid's TestResultReplay.)
func TestResultRouteRefusesEveryItem(t *testing.T) {
	h := newHybridListener(t)
	h.register(t, tenantA, hyPlane)
	h.enqueue(t, tenantA, hyPlane, hyItem1)
	h.seedEvalItem(t, tenantA, hyPlane, hyItem2)
	c, _ := h.client(t, tenantA, hyPlane)
	items, err := h.puller(c, tenantA, hyPlane).Pull(t.Context())
	if err != nil || len(items) != 2 {
		t.Fatalf("pull = %v %v", ids(items), err)
	}
	var bodies []string
	for name, r := range map[string]resultReply{
		"plain item":          h.postResult(t, c, resultBody(hyPlane, hyItem1, "failed", "invalid_item"), hyItem1),
		"dep.eval.grade item": h.postResult(t, c, resultBody(hyPlane, hyItem2, "completed", ""), hyItem2),
		"unknown item":        h.postResult(t, c, resultBody(hyPlane, hyItem3, "completed", ""), hyItem3),
		"other tenant cert":   h.postResult(t, must(h.client(t, tenantB, hyPlane)), resultBody(hyPlane, hyItem1, "failed", "invalid_item"), hyItem1),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s = %+v, want 404", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], b)
		}
	}
	if results, audits := h.resultState(t); results != 0 || audits != 0 {
		t.Fatalf("refused results stored %d rows, %d audit rows", results, audits)
	}
}

// TestResultMount: the route is mounted on the data-plane listener behind the full
// data-plane chain. A caller without a client certificate is refused at the handshake; with
// agp.hybrid off the route is 404 byte-identical to an absent data-plane path.
func TestResultMount(t *testing.T) {
	h := newHybridListener(t)
	h.register(t, tenantA, hyPlane)
	body := resultBody(hyPlane, hyItem1, "failed", "invalid_item")
	t.Run("unauthenticated", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(h.ca.pem)
		anon := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
		resp, err := anon.Post(h.srv.URL+"/v1/hybrid/work-results", "application/json", bytes.NewReader([]byte(body)))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("no client certificate served %d", resp.StatusCode)
		}
	})
	t.Run("pack off", func(t *testing.T) {
		c, _ := h.client(t, tenantA, hyPlane)
		if _, err := h.admin.Exec(`UPDATE entitlements SET state = 'off' WHERE tenant_id = $1 AND pack_id = $2`, tenantA, string(packAgpHybrid)); err != nil {
			t.Fatal(err)
		}
		r := h.postResult(t, c, body, hyItem1)
		req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/hybrid/not-a-route", nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if r.code != http.StatusNotFound || resp.StatusCode != http.StatusNotFound || stripID(r.body) != stripID(string(raw)) {
			t.Fatalf("pack off = %+v, absent = %d %s", r, resp.StatusCode, raw)
		}
	})
}
