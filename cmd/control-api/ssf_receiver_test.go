package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/ssf"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// TestSSFConfig: CONTROL_API_SSF_RECEIVER is unset (off), enabled (on) or a boot error.
func TestSSFConfig(t *testing.T) {
	for value, want := range map[string]bool{"": false, "enabled": true} {
		var c config
		if err := loadSSFConfig(&c, envMap(map[string]string{envSSFReceiver: value})); err != nil || c.ssf.enabled != want {
			t.Fatalf("%q: enabled=%v err=%v", value, c.ssf.enabled, err)
		}
	}
	for _, value := range []string{"true", "on", "Enabled", "enabled "} {
		var c config
		if err := loadSSFConfig(&c, envMap(map[string]string{envSSFReceiver: value})); err == nil || !strings.Contains(err.Error(), envSSFReceiver) {
			t.Fatalf("%q accepted: %v", value, err)
		}
	}
}

// TestSSFCompositionNeedsKill: off composes nothing; enabled without the database or the kill
// composition refuses the boot and starts nothing.
func TestSSFCompositionNeedsKill(t *testing.T) {
	_, d, _ := testComposition(t, nil)
	b := &boot{}
	if err := newSSFComposition(b, d); err != nil || d.ssf != nil || len(b.cleanup) != 0 {
		t.Fatalf("off: err=%v ssf=%v cleanups=%d", err, d.ssf, len(b.cleanup))
	}
	d.cfg.ssf.enabled = true
	if err := newSSFComposition(b, d); !errors.Is(err, errSSFNeedsKill) || d.ssf != nil || len(b.cleanup) != 0 {
		t.Fatalf("enabled without kill: err=%v ssf=%v cleanups=%d", err, d.ssf, len(b.cleanup))
	}
	db := d.db
	d.db, d.kill = nil, &killComposition{svc: kill.NewService(nil, nil)}
	if err := newSSFComposition(b, d); !errors.Is(err, errSSFNeedsKill) || d.ssf != nil {
		t.Fatalf("enabled without the database: err=%v", err)
	}
	d.db = db
	if err := newSSFComposition(b, d); err != nil || d.ssf == nil || d.ssf.directory == nil || len(b.cleanup) != 1 {
		t.Fatalf("enabled with kill: err=%v ssf=%v cleanups=%d", err, d.ssf, len(b.cleanup))
	}
	b.close()
}

type noIssuers struct{}

func (noIssuers) Lookup(string, string) (wim.TrustedIssuer, error) {
	return wim.TrustedIssuer{}, wim.ErrWrongIssuer
}
func (noIssuers) Keys(wim.TrustedIssuer, string) (jwks.Set, error) {
	return jwks.Set{}, wim.ErrIssuerUnavailable
}

type noKillsEngaged struct{}

func (noKillsEngaged) Engage(context.Context, string, kill.Actor, kill.EngageInput) (kill.KillRecord, bool, error) {
	return kill.KillRecord{}, false, kill.ErrUnavailable
}
func (noKillsEngaged) Held(context.Context, string, string) (string, bool, error) {
	return "", false, kill.ErrUnavailable
}

type noReceipts struct{}

func (noReceipts) Append(context.Context, string, map[string]string, time.Time) error { return nil }

// TestSSFRouteMounted: with the receiver composed, POST /v1/ssf/events reaches it without a session
// (public chain: the RFC 8935 400, the security headers, no ErrorV1 body); a session changes nothing;
// unconfigured, the route is the 404 of an unknown route (F13).
func TestSSFRouteMounted(t *testing.T) {
	receiver, err := ssf.New(ssf.Config{Issuers: noIssuers{}, Kills: noKillsEngaged{}, Receipts: noReceipts{}})
	if err != nil {
		t.Fatal(err)
	}
	comp, _, _ := testComposition(t, func(d *deps) { d.ssf = &ssfComposition{receiver: receiver} })
	for _, r := range []*http.Request{httptest.NewRequest(http.MethodPost, "/v1/ssf/events", strings.NewReader("x.y.z")),
		sessionRequest(http.MethodPost, "/v1/ssf/events", "x.y.z", csrfA)} {
		r.Header.Set("Content-Type", "application/secevent+jwt")
		w := do(comp.handler, r)
		var body map[string]string
		if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["err"] != "invalid_request" ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("mounted receiver = %d %v %s", w.Code, w.Header(), w.Body.String())
		}
	}
	off, _, _ := testComposition(t, nil)
	absent := do(off.handler, httptest.NewRequest(http.MethodPost, "/v1/definitely-absent", nil))
	w := do(off.handler, httptest.NewRequest(http.MethodPost, "/v1/ssf/events", strings.NewReader("x.y.z")))
	if w.Code != http.StatusNotFound || errorBody(t, w)["code"] != errorBody(t, absent)["code"] || errorBody(t, w)["message"] != errorBody(t, absent)["message"] {
		t.Fatalf("unconfigured receiver = %d %s, want the unknown route's %d %s", w.Code, w.Body.String(), absent.Code, absent.Body.String())
	}
}
