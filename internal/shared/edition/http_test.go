package edition

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
)

var uuidV7Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type refusal struct {
	Code       string   `json:"code"`
	Message    string   `json:"message"`
	RequestID  string   `json:"request_id"`
	Details    []string `json:"details"`
	ReasonCode string   `json:"reason_code"`
}

// checkRefusal asserts spec I-3's 403 for feature f.
func checkRefusal(t *testing.T, rec *httptest.ResponseRecorder, f Feature) refusal {
	t.Helper()
	if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("refusal: %d %q %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"), rec.Body)
	}
	parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseErrorJSON(%s): %v", rec.Body, err)
	}
	if parsed.GetRequestId() == "" || !slices.Equal(parsed.GetDetails(), []string{"feature:" + string(f)}) {
		t.Fatalf("parsed refusal %v", parsed)
	}
	var r refusal
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		t.Fatal(err)
	}
	if r.Code != "ERROR_CODE_V1_PERMISSION_DENIED" || r.Message != "enterprise licence required" || !uuidV7Pattern.MatchString(r.RequestID) ||
		!slices.Equal(r.Details, []string{"feature:" + string(f)}) || r.ReasonCode != "enterprise_licence_required" {
		t.Fatalf("refusal body %+v", r)
	}
	return r
}

func TestRequireAndWriteRequired(t *testing.T) {
	const id = "01938a6e-1f00-7c00-8a00-0000000000aa"
	rec := httptest.NewRecorder()
	WriteRequired(rec, id, SIEMSinks)
	if r := checkRefusal(t, rec, SIEMSinks); r.RequestID != id {
		t.Fatalf("request_id %q, want %q", r.RequestID, id)
	}
	for _, bad := range []string{"", "not-a-uuid", "01938a6e-1f00-4c00-8a00-0000000000aa"} {
		rec := httptest.NewRecorder()
		WriteRequired(rec, bad, TenancyMultiTenant)
		if r := checkRefusal(t, rec, TenancyMultiTenant); r.RequestID == bad {
			t.Fatalf("request_id %q kept", bad)
		}
	}

	file, keyFile := devFiles(t, devSample())
	licensed := Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: true, Now: func() time.Time { return testNotBefore }})
	for _, c := range []struct {
		name   string
		st     *State
		f      Feature
		called bool
	}{
		{"nil state", nil, SIEMSinks, false},
		{"oss", OSS(), SIEMSinks, false},
		{"licensed, listed", licensed, SIEMSinks, true},
		{"licensed, unlisted", licensed, TenancyMultiTenant, false},
	} {
		called := false
		h := Require(c.st, c.f, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusTeapot)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/x", nil))
		if called != c.called {
			t.Fatalf("%s: next called %v", c.name, called)
		}
		if c.called {
			if rec.Code != http.StatusTeapot {
				t.Fatalf("%s: %d", c.name, rec.Code)
			}
			continue
		}
		checkRefusal(t, rec, c.f)
	}

	err := fmt.Errorf("create: %w", Required(OversightMakerChecker))
	if f, ok := RequiredFeature(err); !ok || f != OversightMakerChecker {
		t.Fatalf("RequiredFeature = %q %v", f, ok)
	}
	if _, ok := RequiredFeature(errors.New("other")); ok {
		t.Fatal("RequiredFeature of another error")
	}
	if _, ok := RequiredFeature(nil); ok {
		t.Fatal("RequiredFeature of nil")
	}
	if Required(SIEMSinks).Error() == "" {
		t.Fatal("empty error text")
	}
}

func serveEdition(t *testing.T, st *State) map[string]any {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(Route, NewHandler(st))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/edition", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("GET /v1/edition: %d %q %q", rec.Code, rec.Header().Get("Cache-Control"), rec.Header().Get("Content-Type"))
	}
	post := httptest.NewRecorder()
	mux.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/v1/edition", nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/edition: %d", post.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// featureStates returns the body's features as id -> enabled, asserting Features order.
func featureStates(t *testing.T, body map[string]any) map[string]bool {
	t.Helper()
	list, _ := body["features"].([]any)
	if len(list) != len(Features) {
		t.Fatalf("features %v", body["features"])
	}
	out := map[string]bool{}
	for i, item := range list {
		m, _ := item.(map[string]any)
		id, _ := m["id"].(string)
		on, ok := m["enabled"].(bool)
		if id != string(Features[i]) || !ok || len(m) != 2 {
			t.Fatalf("feature %d: %v", i, item)
		}
		out[id] = on
	}
	return out
}

func TestEditionHandler(t *testing.T) {
	keys := func(m map[string]any) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	oss := serveEdition(t, OSS())
	if oss["edition"] != "oss" || oss["status"] != "oss" || !slices.Equal(keys(oss), []string{"edition", "features", "status"}) {
		t.Fatalf("oss body %v", oss)
	}
	for id, on := range featureStates(t, oss) {
		if on {
			t.Fatalf("oss: %s enabled", id)
		}
	}
	if nilBody := serveEdition(t, nil); nilBody["edition"] != "oss" || nilBody["status"] != "oss" {
		t.Fatalf("nil state body %v", nilBody)
	}

	l := devSample()
	file, keyFile := devFiles(t, l)
	var now time.Time
	st := Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile, AllowDevKey: true, Now: func() time.Time { return now }})
	licenceKeys := []string{"edition", "expires_at", "features", "grace_until", "licence_id", "licensee", "max_tenants", "not_before", "status", "trust"}

	now = l.NotBefore
	active := serveEdition(t, st)
	if !slices.Equal(keys(active), licenceKeys) || active["edition"] != "development" || active["status"] != "active" ||
		active["trust"] != "development" || active["licence_id"] != testLicenceID || active["licensee"] != "Acme Corp" ||
		active["not_before"] != "2026-12-07T00:00:00Z" || active["expires_at"] != "2027-12-07T00:00:00Z" ||
		active["grace_until"] != "2027-12-21T00:00:00Z" || active["max_tenants"] != float64(5) {
		t.Fatalf("active body %v", active)
	}
	if on := featureStates(t, active); !on["siem.sinks"] || !on["hybrid.data_planes"] || on["tenancy.multi_tenant"] {
		t.Fatalf("active features %v", on)
	}

	now = l.ExpiresAt.Add(time.Hour)
	grace := serveEdition(t, st)
	if grace["status"] != "grace" || !slices.Equal(keys(grace), licenceKeys) || !featureStates(t, grace)["siem.sinks"] {
		t.Fatalf("grace body %v", grace)
	}
	now = l.ExpiresAt.Add(GracePeriod)
	expired := serveEdition(t, st)
	if expired["status"] != "expired" || !slices.Equal(keys(expired), licenceKeys) || featureStates(t, expired)["siem.sinks"] {
		t.Fatalf("expired body %v", expired)
	}

	invalid := serveEdition(t, Load(LoadOptions{LicenceFile: file, DevKeyFile: keyFile}))
	if invalid["edition"] != "oss" || invalid["status"] != "invalid" || invalid["reason"] != "unknown_key" ||
		!slices.Equal(keys(invalid), []string{"edition", "features", "reason", "status"}) {
		t.Fatalf("invalid body %v", invalid)
	}
	for id, on := range featureStates(t, invalid) {
		if on {
			t.Fatalf("invalid: %s enabled", id)
		}
	}
}
