package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// TestEventSubscriptionEgressConfig (F4): CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS becomes an https-only
// allow-list; unset refuses everything, and a private or malformed entry stops the boot.
func TestEventSubscriptionEgressConfig(t *testing.T) {
	var c config
	if err := loadEventSubscriptionConfig(&c, envMap(map[string]string{})); err != nil {
		t.Fatalf("unset: %v", err)
	}
	if err := c.eventSubEgress.Permit("https://hooks.example.com/x"); err == nil {
		t.Fatal("an unset allow-list permitted an endpoint")
	}

	c = config{}
	if err := loadEventSubscriptionConfig(&c, envMap(map[string]string{envEventSubscriptionHosts: "hooks.example.com:443, hooks2.example.com:8443"})); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://hooks.example.com/x", "https://hooks2.example.com:8443/x"} {
		if err := c.eventSubEgress.Permit(raw); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	if err := c.eventSubEgress.Permit("http://hooks.example.com:443/x"); !errors.Is(err, netutil.ErrSchemeNotAllowed) {
		t.Fatalf("http endpoint: %v", err)
	}

	for _, bad := range []string{"10.0.0.1:443", "Hooks.example.com:443", "hooks.example.com", "localhost:443"} {
		c = config{}
		err := loadEventSubscriptionConfig(&c, envMap(map[string]string{envEventSubscriptionHosts: bad}))
		if err == nil || !strings.Contains(err.Error(), "CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS") {
			t.Fatalf("%q: %v", bad, err)
		}
	}

	loaded, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "staging",
		"CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS": "hooks.example.com:443"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.eventSubEgress.Permit("https://hooks.example.com/x"); err != nil {
		t.Fatalf("loadConfig allow-list: %v", err)
	}
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "staging",
		"CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS": "10.0.0.1:443"})); err == nil {
		t.Fatal("loadConfig accepted a private entry")
	}
}

// TestEventSubscriptionRoutesComposed (F4, F14): the routes are mounted behind the bridge, and the
// configured allow-list reaches the service.
func TestEventSubscriptionRoutesComposed(t *testing.T) {
	comp, _, ents := testComposition(t, nil)
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/event-subscriptions", "", ""))
	if code, _ := errorV1Of(t, w.Body.Bytes()); w.Code != http.StatusForbidden || code != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("operator list = %d %s", w.Code, w.Body.String())
	}

	egress, err := netutil.New(netutil.Config{AllowedHosts: []string{"hooks.example.com:443"}})
	if err != nil {
		t.Fatal(err)
	}
	comp, _, ents = testComposition(t, func(d *deps) {
		d.cfg.eventSubEgress = egress
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "admins"))
	})
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	post := func(endpoint, key string) (int, []string, string) {
		t.Helper()
		body := `{"event_types":["platform.kill.engaged"],"endpoint":"` + endpoint + `","secret_ref":"hooks-signing"}`
		r := sessionRequest(http.MethodPost, "/v1/event-subscriptions", body, csrfA)
		r.Header.Set("Idempotency-Key", key)
		w := do(comp.handler, r)
		var details []string
		if w.Code >= 400 {
			_, details = errorV1Of(t, w.Body.Bytes())
		}
		return w.Code, details, w.Body.String()
	}
	// The wired allow-list admits the endpoint, so the request reaches the (fake) database.
	if code, _, body := post("https://hooks.example.com/ent", "es-1"); code == http.StatusNotFound || code == http.StatusBadRequest {
		t.Fatalf("admin valid POST = %d %s", code, body)
	}
	if code, details, body := post("https://other.example.com/x", "es-2"); code != http.StatusBadRequest || !slices.Equal(details, []string{"endpoint_not_allowed"}) {
		t.Fatalf("admin unlisted POST = %d %s", code, body)
	}
}

// errorV1Of decodes an ErrorV1 body's code and details.
func errorV1Of(t *testing.T, raw []byte) (string, []string) {
	t.Helper()
	var e struct {
		Code    string   `json:"code"`
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("not ErrorV1 JSON: %s", raw)
	}
	return e.Code, e.Details
}
