package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

var filterNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func fieldOf(t *testing.T, err error) string {
	t.Helper()
	var fe *FilterError
	if !errors.As(err, &fe) {
		t.Fatalf("error %v is not a *FilterError", err)
	}
	return fe.Field
}

func TestParseFilterWindowRules(t *testing.T) {
	at := func(d time.Duration) string { return filterNow.Add(d).Format(time.RFC3339) }
	for _, c := range []struct {
		name     string
		query    url.Values
		from, to time.Time
	}{
		{"neither end", url.Values{}, time.Time{}, time.Time{}},
		{"from only", url.Values{"from": {at(-72 * time.Hour)}}, filterNow.Add(-72 * time.Hour), filterNow.Add(-48 * time.Hour)},
		{"from only near now", url.Values{"from": {at(-time.Hour)}}, filterNow.Add(-time.Hour), filterNow},
		{"to only", url.Values{"to": {at(-2 * time.Hour)}}, filterNow.Add(-26 * time.Hour), filterNow.Add(-2 * time.Hour)},
		{"to only after now", url.Values{"to": {at(time.Hour)}}, filterNow.Add(-24 * time.Hour), filterNow},
		{"both, to after now", url.Values{"from": {at(-3 * time.Hour)}, "to": {at(time.Hour)}}, filterNow.Add(-3 * time.Hour), filterNow},
		{"31 days", url.Values{"from": {at(-31 * 24 * time.Hour)}, "to": {at(0)}}, filterNow.Add(-31 * 24 * time.Hour), filterNow},
		{"offset converted to UTC", url.Values{"from": {"2026-12-31T10:30:00+05:30"}, "to": {"2026-12-31T06:00:00Z"}}, time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC), time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := ParseFilter(c.query, filterNow)
			if err != nil {
				t.Fatalf("ParseFilter: %v", err)
			}
			if !f.From.Equal(c.from) || !f.To.Equal(c.to) {
				t.Fatalf("window = [%s, %s], want [%s, %s]", f.From, f.To, c.from, c.to)
			}
			if !c.from.IsZero() && (f.From.Location() != time.UTC || f.To.Location() != time.UTC) {
				t.Fatalf("window not in UTC: %s %s", f.From, f.To)
			}
		})
	}
	for _, c := range []struct {
		name  string
		query url.Values
	}{
		{"reversed", url.Values{"from": {at(-time.Hour)}, "to": {at(-2 * time.Hour)}}},
		{"empty", url.Values{"from": {at(-time.Hour)}, "to": {at(-time.Hour)}}},
		{"31 days and a second", url.Values{"from": {at(-31*24*time.Hour - time.Second)}, "to": {at(0)}}},
		{"from in the future", url.Values{"from": {at(time.Hour)}}},
		{"to at the start of time", url.Values{"to": {"0001-01-02T00:00:00Z"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseFilter(c.query, filterNow)
			if got := fieldOf(t, err); got != "from" {
				t.Fatalf("field = %q, want from", got)
			}
		})
	}
}

func TestParseFilterRefusesRepeatedAndMalformed(t *testing.T) {
	long := strings.Repeat("a", 129)
	cases := []struct {
		field, value string
	}{
		{"from", "yesterday"}, {"from", "2026-12-30"}, {"from", ""},
		{"to", "2026-12-31 10:00:00"}, {"to", ""},
		{"action", "Kill.engage"}, {"action", "kill engage"}, {"action", "1kill"}, {"action", "kill%"}, {"action", long}, {"action", ""},
		{"outcome", "Allowed"}, {"outcome", "al-lowed"}, {"outcome", strings.Repeat("a", 65)}, {"outcome", ""},
		{"resource", "Agent"}, {"resource", "agent run"}, {"resource", long}, {"resource", ""},
		{"actor_principal_id", "not-a-uuid"}, {"actor_principal_id", "01999999000070008000000000000a2"}, {"actor_principal_id", ""},
		{"request_id", ""}, {"request_id", strings.Repeat("r", 257)}, {"request_id", "req\x01one"}, {"request_id", "Bearer placeholder"}, {"request_id", "token=placeholder"}, {"request_id", strings.Repeat("é", 257)},
	}
	for _, c := range cases {
		t.Run(c.field+"="+c.value, func(t *testing.T) {
			_, err := ParseFilter(url.Values{c.field: {c.value}}, filterNow)
			if got := fieldOf(t, err); got != c.field {
				t.Fatalf("field = %q, want %q", got, c.field)
			}
			if got := errorDetails(err); !slices.Equal(got, []string{"field:" + c.field}) {
				t.Fatalf("details = %v", got)
			}
		})
	}
	valid := map[string]string{"from": "2026-12-31T00:00:00Z", "to": "2026-12-31T01:00:00Z", "action": "kill.engage", "outcome": "allowed",
		"resource": "agent_run", "actor_principal_id": "01999999-0000-7000-8000-0000000000a2", "request_id": "req-one"}
	for _, field := range filterParams {
		t.Run("repeated "+field, func(t *testing.T) {
			_, err := ParseFilter(url.Values{field: {valid[field], valid[field]}}, filterNow)
			if got := fieldOf(t, err); got != field {
				t.Fatalf("field = %q, want %q", got, field)
			}
		})
	}
	// Two bad fields: the first in the checking order is reported, and repeats are checked first.
	for _, c := range []struct {
		query url.Values
		field string
	}{
		{url.Values{"request_id": {"Bearer placeholder"}, "action": {"Kill"}}, "action"},
		{url.Values{"request_id": {"req-one", "req-two"}, "from": {"yesterday"}}, "request_id"},
	} {
		if _, err := ParseFilter(c.query, filterNow); fieldOf(t, err) != c.field {
			t.Fatalf("%v reported %q, want %q", c.query, fieldOf(t, err), c.field)
		}
	}
	// request_id length is counted in characters: 256 two-byte characters are accepted.
	if f, err := ParseFilter(url.Values{"request_id": {strings.Repeat("é", 256)}}, filterNow); err != nil || f.RequestID == "" {
		t.Fatalf("256-character request id refused: %v", err)
	}
	q := url.Values{"unknown": {"1", "2"}, "actor_principal_id": {"01999999-0000-7000-8000-0000000000A2"}}
	for k, v := range valid {
		if k != "actor_principal_id" {
			q.Set(k, v)
		}
	}
	f, err := ParseFilter(q, filterNow)
	if err != nil {
		t.Fatalf("valid filters refused: %v", err)
	}
	if f.ActorPrincipalID != "01999999-0000-7000-8000-0000000000a2" || f.Action != "kill.engage" || f.Outcome != "allowed" || f.Resource != "agent_run" || f.RequestID != "req-one" {
		t.Fatalf("parsed = %+v", f)
	}
}

func TestParseFilterActionPrefix(t *testing.T) {
	f, err := ParseFilter(url.Values{"action": {"agent_run."}}, filterNow)
	if err != nil || !f.ActionPrefix || f.Action != "agent_run." {
		t.Fatalf("prefix = %+v %v", f, err)
	}
	conditions, args := f.clause("01999999-0000-7000-8000-000000000001", []any{"tenant", int64(0)})
	if conditions != " AND starts_with(action, $3)" || len(args) != 3 || args[2] != "agent_run." {
		t.Fatalf("prefix clause = %q %v", conditions, args)
	}
	exact, err := ParseFilter(url.Values{"action": {"agent_run.step"}}, filterNow)
	if err != nil || exact.ActionPrefix {
		t.Fatalf("exact = %+v %v", exact, err)
	}
	if conditions, _ := exact.clause("t", []any{"tenant", int64(0)}); conditions != " AND action = $3" {
		t.Fatalf("exact clause = %q", conditions)
	}
	all, err := ParseFilter(url.Values{"from": {"2026-12-30T00:00:00Z"}, "to": {"2026-12-31T00:00:00Z"}, "action": {"kill."}, "outcome": {"denied"},
		"resource": {"kill"}, "actor_principal_id": {"01999999-0000-7000-8000-0000000000a2"}, "request_id": {"req-one"}}, filterNow)
	if err != nil {
		t.Fatal(err)
	}
	conditions, args = all.clause("01999999-0000-7000-8000-000000000001", []any{"tenant", int64(0)})
	if strings.Contains(strings.ToUpper(conditions), "LIKE") || len(args) != 11 || !strings.Contains(conditions, "$11") {
		t.Fatalf("all clause = %q (%d args)", conditions, len(args))
	}
	for _, value := range []string{"kill.", "denied", "req-one", "01999999", "2026"} {
		if strings.Contains(conditions, value) {
			t.Fatalf("value %q interpolated into %q", value, conditions)
		}
	}
	if got := all.Names(); got != "action,actor_principal_id,from,outcome,request_id,resource,to" {
		t.Fatalf("names = %q", got)
	}
	if got := (Filter{}).Names(); got != "none" {
		t.Fatalf("empty names = %q", got)
	}
}

func TestActorDigestsMatchWriters(t *testing.T) {
	const tenant, principal = "01999999-0000-7000-8000-000000000001", "01999999-0000-7000-8000-0000000000a2"
	// Computed outside Go from the three framings: ent-harness/actor/v1:<tenant>:<principal>
	// (kill/http.go and most writers), ent-harness/audit-actor/v1 NUL <tenant> NUL <principal>
	// (this package's audit.read row and the archive) and the bare <principal> (the control
	// API's SCIM session refusal). The writers' own packages pin the first and the third to
	// these values (kill TestKillActorFramingMatchesAuditFilter, control-api
	// TestSCIMActorFramingMatchesAuditFilter), so this package reads nothing outside itself.
	want := []string{
		"principal:ffc70de4c1564839b3ec17ffa27ebbde4a8991698aaaebf32facde55c5cb711b",
		"principal:fe3b451606211f38ba6b620f11e17ef10bf5975ffaf41fc637db13ef8f4f8e15",
		"principal:78b0705566ef755547c3fe212b069dd7712689768114eebc7b135c421ac0f97c",
	}
	if got := ActorDigests(tenant, principal); !slices.Equal(got, want) {
		t.Fatalf("ActorDigests = %v, want %v", got, want)
	}
	if got := auditReadActor(tenant, principal); got != want[1] {
		t.Fatalf("audit.read actor = %q", got)
	}
	if other := ActorDigests("01999999-0000-7000-8000-000000000002", principal); other[0] == want[0] || other[1] == want[1] {
		t.Fatal("digests do not depend on the tenant")
	}
}

func TestAuditEventsRefusesBadFilterBeforeRead(t *testing.T) {
	ctx, err := tenancy.WithTenant(context.Background(), "01999999-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithVerifiedIdentity(ctx, "auditor", "01999999-0000-7000-8000-0000000000a2")
	// A nil database: a refused filter must answer before any read or audit write. A request
	// that reaches the database panics; serve turns that into a failure, not a crash.
	h := NewHandler(nil)
	serve := func(path string, ctx context.Context) (w *httptest.ResponseRecorder) {
		t.Helper()
		defer func() {
			if recover() != nil {
				t.Fatalf("%s: filter not refused before the database read", path)
			}
		}()
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx))
		return w
	}
	for path, field := range map[string]string{
		"/api/v1/audit-events?outcome=denied;resource=kill":                                 "query",
		"/api/v1/audit-events?request_id=bad%zz&outcome=denied":                             "query",
		"/api/v1/audit-events?action=Kill":                                                  "action",
		"/api/v1/audit-events?outcome=denied&outcome=allowed":                               "outcome",
		"/api/v1/audit-events?from=2026-12-01T00:00:00Z&to=2026-11-01T00:00:00Z":            "from",
		"/api/v1/audit-events?actor_principal_id=someone":                                   "actor_principal_id",
		"/api/v1/audit-events?limit=10&request_id=" + url.QueryEscape("Bearer placeholder"): "request_id",
	} {
		w := serve(path, ctx)
		var body struct {
			Code      string   `json:"code"`
			Message   string   `json:"message"`
			RequestID string   `json:"request_id"`
			Details   []string `json:"details"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v %s", path, err, w.Body.String())
		}
		if w.Code != http.StatusBadRequest || body.Code != "ERROR_CODE_V1_INVALID_ARGUMENT" || !slices.Equal(body.Details, []string{"field:" + field}) || body.RequestID == "" {
			t.Fatalf("%s = %d %s", path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "someone") || strings.Contains(w.Body.String(), "placeholder") {
			t.Fatalf("%s echoed the value: %s", path, w.Body.String())
		}
	}
	// Authentication and RBAC answer before the filters: no parameter oracle without audit.read.
	base, err := tenancy.WithTenant(context.Background(), "01999999-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		ctx    context.Context
		status int
	}{
		{"no verified identity", base, http.StatusUnauthorized},
		{"operator", WithVerifiedIdentity(base, "operator", "01999999-0000-7000-8000-0000000000a2"), http.StatusForbidden},
	} {
		w := serve("/api/v1/audit-events?action=Kill", c.ctx)
		if w.Code != c.status || strings.Contains(w.Body.String(), "details") {
			t.Fatalf("%s with a bad filter = %d %s, want %d without details", c.name, w.Code, w.Body.String(), c.status)
		}
	}
}
