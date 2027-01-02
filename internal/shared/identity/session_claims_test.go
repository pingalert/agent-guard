package identity_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"sort"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// sessionBody is GET /auth/session with the given session cookie (none: the harness's cookie jar).
func sessionBody(t *testing.T, h *harness, cookie *http.Cookie) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.app.URL+"/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := h.client
	if cookie != nil {
		bare := *h.app.Client()
		client = &bare
		req.AddCookie(cookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/auth/session = %d %v", resp.StatusCode, err)
	}
	return got
}

// TestSessionReportsOwnClaims: GET /auth/session reports the session's own sign-in name (omitted when the IdP sent
// none) and its own groups claim, sorted ([] when the claim was absent). Two sessions signed in with different
// claims each report their own, whichever signed in last.
func TestSessionReportsOwnClaims(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	h.mode.extra = map[string]any{"preferred_username": "Avery@Example.com", "groups": []string{"zeta", "alpha", "mid"}}
	first := h.loginSession(t)
	firstCookie := &http.Cookie{Name: "ag_session", Value: first.ID}
	// A fresh cookie jar, so the second sign-in does not rotate (end) the first session.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.client.Jar = jar
	h.mode.extra = map[string]any{"groups": []string{}}
	second := h.loginSession(t)
	secondCookie := &http.Cookie{Name: "ag_session", Value: second.ID}

	got := sessionBody(t, h, firstCookie)
	if got["user_name"] != "avery@example.com" || fmt.Sprint(got["groups"]) != "[alpha mid zeta]" {
		t.Fatalf("first session claims: user_name %v groups %v, want avery@example.com [alpha mid zeta]", got["user_name"], got["groups"])
	}
	got = sessionBody(t, h, secondCookie)
	if _, present := got["user_name"]; present {
		t.Fatalf("second session reports user_name %v, want it omitted (the IdP sent none)", got["user_name"])
	}
	groups, isList := got["groups"].([]any)
	if !isList || len(groups) != 0 {
		t.Fatalf("second session groups %#v, want [] (the claim was empty)", got["groups"])
	}
	stored, err := h.store.GetSession(context.Background(), first.ID)
	if err != nil || fmt.Sprint(stored.Groups) != "[zeta alpha mid]" {
		t.Fatalf("stored groups %v %v, want the claim order kept", stored.Groups, err)
	}
}

// TestSessionBodyMatchesSpec: with every optional value present, the keys GET /auth/session sends are exactly the
// properties of its 200 schema in api/openapi/platform-v1.yaml, and every required property is sent.
func TestSessionBodyMatchesSpec(t *testing.T) {
	named := func(context.Context, string) string { return "Placeholder Org" }
	h := newHarnessFull(t, 15*time.Minute, 8*time.Hour, nil, nil, named, nil)
	h.mode.extra = map[string]any{"preferred_username": "avery", "name": "Avery Stone", "groups": []string{"ops"}}
	h.loginSession(t)
	got := sessionBody(t, h, nil)

	raw, err := os.ReadFile("../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	// paths./auth/session.get.responses.200.content.application/json.schema
	node := any(spec)
	for _, key := range []string{"paths", "/auth/session", "get", "responses", "200", "content", "application/json", "schema"} {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("spec has no %s under GET /auth/session", key)
		}
		node = m[key]
	}
	schema, _ := node.(map[string]any)
	properties, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]any)
	var sent, documented []string
	for k := range got {
		sent = append(sent, k)
	}
	for k := range properties {
		documented = append(documented, k)
	}
	sort.Strings(sent)
	sort.Strings(documented)
	if fmt.Sprint(sent) != fmt.Sprint(documented) {
		t.Fatalf("GET /auth/session sends %v, the spec documents %v", sent, documented)
	}
	for _, k := range required {
		if _, ok := got[fmt.Sprint(k)]; !ok {
			t.Fatalf("required property %s not sent", k)
		}
	}
}
