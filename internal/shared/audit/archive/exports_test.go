package archive

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// unit tests of the SIEM export operations (no Docker).

const (
	exTenantA   = "0199a000-0000-7000-8000-00000000000a"
	exTenantB   = "0199a000-0000-7000-8000-00000000000b"
	exPrincipal = "0199a000-0000-7000-8000-0000000000f1"
	exEndpoint  = "https://splunk.example.com:8088/services/collector/event"
)

var (
	exNow     = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	exAllowed = []string{"splunk.example.com"}
	hex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func exStr(s string) *string { return &s }

func exInput() StartInput {
	return StartInput{Kind: exStr("splunk_hec"), Endpoint: exStr(exEndpoint), Index: exStr("ent_audit"), HECTokenSecret: exStr("hec"),
		SigningSecret: exStr("hmac"), From: exStr("2026-11-01T00:00:00Z"), To: exStr("2026-11-29T00:00:00Z")}
}

func TestValidateExportWindow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to time.Time
		ok       bool
	}{
		{"exactly 30 days ending now", exNow.Add(-30 * day), exNow, true},
		{"starting exactly 365 days before now", exNow.Add(-365 * day), exNow.Add(-364 * day), true},
		{"ending now plus 5 minutes", exNow.Add(-day), exNow.Add(5 * time.Minute), true},
		{"from equals to", exNow.Add(-day), exNow.Add(-day), false},
		{"reversed", exNow, exNow.Add(-day), false},
		{"30 days plus one second", exNow.Add(-30*day - time.Second), exNow, false},
		{"starting 365 days plus one second before now", exNow.Add(-365*day - time.Second), exNow.Add(-364 * day), false},
		{"ending now plus 5 minutes and one second", exNow.Add(-day), exNow.Add(5*time.Minute + time.Second), false},
		{"zero from", time.Time{}, exNow, false},
	} {
		err := ValidateExportWindow(tc.from, tc.to, exNow)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrInvalid)) {
			t.Fatalf("%s: err=%v", tc.name, err)
		}
	}
}

func TestExportSecretRefNamespace(t *testing.T) {
	ref, ok := ExportSecretRef(exTenantA, "hec-main")
	if !ok || ref != "tenants/"+exTenantA+"/siem-export/hec-main" {
		t.Fatalf("ExportSecretRef(A, hec-main) = %q, %v", ref, ok)
	}
	if _, ok := ExportSecretRef(exTenantA, strings.Repeat("a", 63)); !ok {
		t.Fatal("a 63-character name is refused")
	}
	for _, name := range []string{"", "Hec", "a/b", "../x", "a..b", ".x", strings.Repeat("a", 64), "my-secret", "hec-token", "password"} {
		if ref, ok := ExportSecretRef(exTenantA, name); ok || ref != "" {
			t.Fatalf("ExportSecretRef(A, %q) = %q, %v", name, ref, ok)
		}
	}
	if ref, ok := ExportSecretRef("not-a-uuid", "hec"); ok || ref != "" {
		t.Fatalf("ExportSecretRef(not-a-uuid, hec) = %q, %v", ref, ok)
	}
	refA, _ := ExportSecretRef(exTenantA, "hec")
	refB, _ := ExportSecretRef(exTenantB, "hec")
	if !ValidExportSecretRef(exTenantA, refA) {
		t.Fatalf("A's own reference %q refused", refA)
	}
	prefixA := "tenants/" + exTenantA + "/siem-export/"
	for _, ref := range []string{refB, "database-url", prefixA + "x/y", prefixA + "..", "tenants/" + exTenantA + "/event-subscriptions/hec"} {
		if ValidExportSecretRef(exTenantA, ref) {
			t.Fatalf("ValidExportSecretRef(A, %q) = true", ref)
		}
	}
}

func TestValidateStartInput(t *testing.T) {
	op, err := validateStart(exTenantA, exAllowed, exInput(), exNow)
	if err != nil {
		t.Fatalf("valid input: %v", err)
	}
	hecRef, _ := ExportSecretRef(exTenantA, "hec")
	hmacRef, _ := ExportSecretRef(exTenantA, "hmac")
	if op.HECTokenRef != hecRef || op.SigningSecretRef != hmacRef || op.Kind != "splunk_hec" || !hex64.MatchString(op.requestSHA) {
		t.Fatalf("valid input: %+v (digest %q)", op, op.requestSHA)
	}
	if op.Endpoint != exEndpoint || op.Index != "ent_audit" || op.tenantID != exTenantA {
		t.Fatalf("valid input fields: %+v", op)
	}
	again, err := validateStart(exTenantA, exAllowed, exInput(), exNow)
	if err != nil || again.requestSHA != op.requestSHA {
		t.Fatalf("same input, another digest: %v %q %q", err, again.requestSHA, op.requestSHA)
	}
	other := exInput()
	other.Index = exStr("other")
	if o, err := validateStart(exTenantA, exAllowed, other, exNow); err != nil || o.requestSHA == op.requestSHA {
		t.Fatalf("index other: %v, same digest %v", err, o.requestSHA == op.requestSHA)
	}

	invalid := map[string]func(*StartInput){
		"nil kind":           func(in *StartInput) { in.Kind = nil },
		"nil endpoint":       func(in *StartInput) { in.Endpoint = nil },
		"nil index":          func(in *StartInput) { in.Index = nil },
		"nil hec secret":     func(in *StartInput) { in.HECTokenSecret = nil },
		"nil signing secret": func(in *StartInput) { in.SigningSecret = nil },
		"nil from":           func(in *StartInput) { in.From = nil },
		"nil to":             func(in *StartInput) { in.To = nil },
		"kind https":         func(in *StartInput) { in.Kind = exStr("https") },
		"index Main":         func(in *StartInput) { in.Index = exStr("Main") },
		"index password":     func(in *StartInput) { in.Index = exStr("password") },
		"hec secret ../x":    func(in *StartInput) { in.HECTokenSecret = exStr("../x") },
		"signing secret a/b": func(in *StartInput) { in.SigningSecret = exStr("a/b") },
		"from yesterday":     func(in *StartInput) { in.From = exStr("yesterday") },
		"to in the future":   func(in *StartInput) { in.To = exStr("2026-12-29T00:00:00Z") },
	}
	for name, mutate := range invalid {
		in := exInput()
		mutate(&in)
		_, err := validateStart(exTenantA, exAllowed, in, exNow)
		if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("%s: err=%v", name, err)
		}
	}

	notAllowed := map[string]string{
		"http":                   "http://splunk.example.com/services/collector/event",
		"query":                  exEndpoint + "?x=1",
		"fragment":               exEndpoint + "#f",
		"userinfo":               "https://user@splunk.example.com:8088/services/collector/event",
		"at in the path":         "https://splunk.example.com/a@b/services/collector/event",
		"raw path":               "https://splunk.example.com:8088/services/collector/raw",
		"other host":             "https://other.example.com:8088/services/collector/event",
		"credential-shaped path": "https://splunk.example.com/token/services/collector/event",
		"over 2048 bytes":        "https://splunk.example.com/" + strings.Repeat("a", 2048) + "/services/collector/event",
		"HEC token GUID in path": "https://splunk.example.com/hec/0f3c1a2b-1c2d-4e5f-8a9b-0c1d2e3f4a5b/services/collector/event",
		"proxy prefix":           "https://splunk.example.com/proxy/services/collector/event",
	}
	for name, endpoint := range notAllowed {
		in := exInput()
		in.Endpoint = exStr(endpoint)
		if _, err := validateStart(exTenantA, exAllowed, in, exNow); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	// A credential word in a listed host: only the credential-shaped-text rule refuses it.
	in := exInput()
	in.Endpoint = exStr("https://token.example.com/services/collector/event")
	if _, err := validateStart(exTenantA, []string{"token.example.com"}, in, exNow); !errors.Is(err, ErrEndpointNotAllowed) {
		t.Fatalf("credential-shaped listed host: err=%v", err)
	}
	// Over 2048 bytes with the exact HEC path and a listed host: only the length rule refuses it.
	longHost := strings.Repeat(strings.Repeat("a", 60)+".", 36) + "example.com"
	in.Endpoint = exStr("https://" + longHost + hecPath)
	if _, err := validateStart(exTenantA, []string{longHost}, in, exNow); !errors.Is(err, ErrEndpointNotAllowed) {
		t.Fatalf("over 2048 bytes on a listed host: err=%v", err)
	}
	if _, err := validateStart(exTenantA, nil, exInput(), exNow); !errors.Is(err, ErrEndpointNotAllowed) {
		t.Fatalf("nil allow-list: err=%v", err)
	}
}

func TestExportPermitted(t *testing.T) {
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"siem-export-worker", ""} {
		start, read := exportPermitted(role, true), exportPermitted(role, false)
		wantStart, wantRead := role == "admin", role == "admin" || role == "auditor"
		if start != wantStart || read != wantRead {
			t.Fatalf("%q: (start, read) = (%v, %v), want (%v, %v)", role, start, read, wantStart, wantRead)
		}
	}
}

func TestExportErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{ErrUnauthenticated, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"},
		{ErrForbidden, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"},
		{ErrNotFound, 404, "ERROR_CODE_V1_NOT_FOUND", "not found"},
		{ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"},
		{ErrEndpointNotAllowed, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"},
		{ErrConflict, 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict"},
		{tenancy.ErrTenantNotActive, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "tenant is not active"},
		{ErrExportLimit, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "export limit reached"},
		{ErrUnavailable, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"},
		{errors.New("plain"), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"},
	} {
		status, code, message := exportStatusOf(tc.err)
		if status != tc.status || code != tc.code || message != tc.message {
			t.Fatalf("%v: (%d, %s, %s)", tc.err, status, code, message)
		}
	}
	if err := insertErr(&pq.Error{Code: "54000"}); !errors.Is(err, ErrExportLimit) {
		t.Fatalf("54000: %v", err)
	}
	if err := insertErr(&pq.Error{Code: "23505"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("23505: %v", err)
	}
	if err := insertErr(errors.New("plain")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("plain: %v", err)
	}
}

type exportAnswer struct {
	Code      string          `json:"code"`
	Message   string          `json:"message"`
	RequestID string          `json:"request_id"`
	Details   json.RawMessage `json:"details"`
}

func exValidBody() string {
	b, _ := json.Marshal(exInput())
	return string(b)
}

func TestExportsHandlerGuards(t *testing.T) {
	opID := "0199a000-0000-7000-8000-0000000000c1"
	svc := &ExportService{AllowedHosts: exAllowed, Now: func() time.Time { return exNow }}
	h := NewExportsHandler(svc)
	anon := context.Background()
	auditor := tenantCtx(t, exTenantA, "auditor", exPrincipal)
	operator := tenantCtx(t, exTenantA, "operator", exPrincipal)
	admin := tenantCtx(t, exTenantA, "admin", exPrincipal)
	otherHost := strings.Replace(exValidBody(), "splunk.example.com", "other.example.com", 1)

	type row struct {
		name    string
		handler http.Handler
		ctx     context.Context
		method  string
		path    string
		body    string
		key     string
		status  int
		code    string
		detail  string
	}
	rows := []row{
		{"nil service POST", NewExportsHandler(nil), admin, "POST", "/v1/audit/exports", exValidBody(), "op-1", 503, "ERROR_CODE_V1_UNAVAILABLE", ""},
		{"nil service GET list", NewExportsHandler(nil), admin, "GET", "/v1/audit/exports", "", "", 503, "ERROR_CODE_V1_UNAVAILABLE", ""},
		{"nil service GET id", NewExportsHandler(nil), admin, "GET", "/v1/audit/exports/" + opID, "", "", 503, "ERROR_CODE_V1_UNAVAILABLE", ""},
		{"unauthenticated POST", h, anon, "POST", "/v1/audit/exports", "{", "op-1", 401, "ERROR_CODE_V1_UNAUTHENTICATED", ""},
		{"unauthenticated GET list", h, anon, "GET", "/v1/audit/exports?x=1", "", "", 401, "ERROR_CODE_V1_UNAUTHENTICATED", ""},
		{"unauthenticated GET id", h, anon, "GET", "/v1/audit/exports/" + opID, "", "", 401, "ERROR_CODE_V1_UNAUTHENTICATED", ""},
		{"auditor POST valid", h, auditor, "POST", "/v1/audit/exports", exValidBody(), "op-1", 403, "ERROR_CODE_V1_PERMISSION_DENIED", ""},
		{"auditor POST malformed", h, auditor, "POST", "/v1/audit/exports", "{", "op-1", 403, "ERROR_CODE_V1_PERMISSION_DENIED", ""},
		{"operator POST malformed", h, operator, "POST", "/v1/audit/exports", "{", "op-1", 403, "ERROR_CODE_V1_PERMISSION_DENIED", ""},
		{"operator GET list", h, operator, "GET", "/v1/audit/exports", "", "", 403, "ERROR_CODE_V1_PERMISSION_DENIED", ""},
		{"operator GET id", h, operator, "GET", "/v1/audit/exports/" + opID, "", "", 403, "ERROR_CODE_V1_PERMISSION_DENIED", ""},
		{"admin POST without key", h, admin, "POST", "/v1/audit/exports", exValidBody(), "", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin POST credential-shaped key", h, admin, "POST", "/v1/audit/exports", exValidBody(), "api-token-1", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin POST query", h, admin, "POST", "/v1/audit/exports?x=1", exValidBody(), "op-1", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin POST unknown field", h, admin, "POST", "/v1/audit/exports", strings.Replace(exValidBody(), `{`, `{"kinds":"splunk_hec",`, 1), "op-1", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin POST trailing data", h, admin, "POST", "/v1/audit/exports", exValidBody() + "{}", "op-1", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin POST 70 KiB", h, admin, "POST", "/v1/audit/exports", strings.Replace(exValidBody(), `"ent_audit"`, `"`+strings.Repeat("a", 70<<10)+`"`, 1), "op-1", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin POST other host", h, admin, "POST", "/v1/audit/exports", otherHost, "op-1", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ReasonEndpointNotAllowed},
		{"admin GET list query", h, admin, "GET", "/v1/audit/exports?x=1", "", "", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin GET id query", h, admin, "GET", "/v1/audit/exports/" + opID + "?x=1", "", "", 400, "ERROR_CODE_V1_INVALID_ARGUMENT", ""},
		{"admin GET malformed id", h, admin, "GET", "/v1/audit/exports/not-a-uuid", "", "", 404, "ERROR_CODE_V1_NOT_FOUND", ""},
		{"admin DELETE id", h, admin, "DELETE", "/v1/audit/exports/" + opID, "", "", 404, "ERROR_CODE_V1_NOT_FOUND", ""},
		{"admin POST valid without database", h, admin, "POST", "/v1/audit/exports", exValidBody(), "op-1", 503, "ERROR_CODE_V1_UNAVAILABLE", ""},
		{"admin GET list without database", h, admin, "GET", "/v1/audit/exports", "", "", 503, "ERROR_CODE_V1_UNAVAILABLE", ""},
	}
	for _, tc := range rows {
		var r *http.Request
		if tc.body != "" {
			r = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		} else {
			r = httptest.NewRequest(tc.method, tc.path, nil)
		}
		if tc.key != "" {
			r.Header.Set("Idempotency-Key", tc.key)
		}
		w := httptest.NewRecorder()
		tc.handler.ServeHTTP(w, r.WithContext(tc.ctx))
		checkExportAnswer(t, tc.name, w, tc.status, tc.code, tc.detail)
	}

	w := httptest.NewRecorder()
	writeExportError(w, admin, ErrExportLimit)
	checkExportAnswer(t, "export limit", w, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "")
}

func checkExportAnswer(t *testing.T, name string, w *httptest.ResponseRecorder, status int, code, detail string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("%s: status %d, want %d (%s)", name, w.Code, status, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: Cache-Control %q", name, w.Header().Get("Cache-Control"))
	}
	var body exportAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: body %q: %v", name, w.Body.String(), err)
	}
	if body.Code != code {
		t.Fatalf("%s: code %q, want %q", name, body.Code, code)
	}
	want := `[]`
	if detail != "" {
		want = `["` + detail + `"]`
	}
	if string(body.Details) != want {
		t.Fatalf("%s: details %s, want %s", name, body.Details, want)
	}
}

func TestExportWorkerTickObservesListError(t *testing.T) {
	db, err := sql.Open("postgres", "host=127.0.0.1 port=1 connect_timeout=1 sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := newUUIDv7(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var observed []string
	w := &ExportWorker{DB: db, Exporter: &SIEMExporter{}, WorkerID: id, Observe: func(r string) { observed = append(observed, r) }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, err := w.Tick(ctx)
	if !errors.Is(err, ErrUnavailable) || n != 0 {
		t.Fatalf("Tick = %d, %v", n, err)
	}
	if len(observed) != 1 || observed[0] != RunError {
		t.Fatalf("observed %v, want [error]", observed)
	}
}
