//go:build integration

package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	filterCaller = "01999999-0000-7000-8000-0000000000a2"
	filterPerson = "01999999-0000-7000-8000-0000000000b3"
	filterOther  = "01999999-0000-7000-8000-0000000000c4"
)

type filterPage struct {
	Items []struct {
		Sequence   int64  `json:"sequence"`
		ID         string `json:"id"`
		Action     string `json:"action"`
		Outcome    string `json:"outcome"`
		OccurredAt string `json:"occurred_at"`
	} `json:"items"`
	NextCursor string `json:"next_cursor"`
}

// filterDB is auditDB with shared migration 0035 (the time index) applied as well.
func filterDB(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	admin, app := auditDB(t)
	body, err := os.ReadFile("../../../migrations/0035_audit_events_time_index.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(string(body)); err != nil {
		t.Fatal(err)
	}
	var index string
	if err := admin.QueryRow("SELECT indexdef FROM pg_indexes WHERE indexname = 'audit_events_tenant_time'").Scan(&index); err != nil || !strings.Contains(index, "(tenant_id, occurred_at DESC)") {
		t.Fatalf("time index = %q %v", index, err)
	}
	return admin, app
}

func seedFilter(t *testing.T, app *sql.DB, tenant string, e Event) Event {
	t.Helper()
	ctx, tx := scoped(t, app, tenant)
	out, err := (AuditWriter{}).AppendTx(ctx, tx, e)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return out
}

func readFilter(t *testing.T, app *sql.DB, tenant string, query url.Values) (int, filterPage) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithVerifiedIdentity(ctx, "auditor", filterCaller)
	w := httptest.NewRecorder()
	NewHandler(app).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit-events?"+query.Encode(), nil).WithContext(ctx))
	var page filterPage
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatalf("body: %v %s", err, w.Body.String())
		}
	}
	return w.Code, page
}

func pageIDs(page filterPage) []string {
	ids := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		if item.Action != "audit.read" {
			ids = append(ids, item.ID)
		}
	}
	return ids
}

// seedTrail writes seven past events of tenantOne, newest last: the window tests use windows that
// end before now, so the read's own audit.read rows never fall inside them.
func seedTrail(t *testing.T, app *sql.DB) (base time.Time, ids []string) {
	t.Helper()
	base = time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Second)
	person := ActorDigests(tenantOne, filterPerson)
	for i, e := range []Event{
		{Actor: person[0], Action: "kill.engage", Resource: "kill", Outcome: "success", RequestID: "req-one"},
		{Actor: "system:fixture", Action: "kill.release", Resource: "kill", Outcome: "denied", RequestID: "req-two"},
		{Actor: "system:fixture", Action: "killswitch.set", Resource: "kill", Outcome: "success", RequestID: "req-three"},
		{Actor: "system:fixture", Action: "agentxrun.step", Resource: "agent_run", Outcome: "success", RequestID: "req-four"},
		{Actor: person[1], Action: "agent_run.step", Resource: "agent_run", Outcome: "denied", RequestID: "req-five"},
		{Actor: "service:fixture", Action: "policy.change", Resource: "policy", Outcome: "success", RequestID: "req-six"},
		{Actor: person[2], Action: "session.refused", Resource: "session", Outcome: "deprovisioned", RequestID: "req-seven"},
	} {
		e.OccurredAt = base.Add(time.Duration(i) * time.Hour)
		ids = append(ids, seedFilter(t, app, tenantOne, e).ID)
	}
	return base, ids
}

func TestAuditEventsFiltersByEachField(t *testing.T) {
	_, app := filterDB(t)
	base, ids := seedTrail(t, app)
	at := func(h int) string { return base.Add(time.Duration(h) * time.Hour).Format(time.RFC3339) }
	reversed := func(in ...string) []string { out := slices.Clone(in); slices.Reverse(out); return out }
	for _, c := range []struct {
		name  string
		query url.Values
		want  []string
	}{
		{"window", url.Values{"from": {at(1)}, "to": {at(3)}}, reversed(ids[1], ids[2], ids[3])},
		{"from only", url.Values{"from": {at(4)}}, reversed(ids[4], ids[5], ids[6])},
		{"to only", url.Values{"to": {at(5)}}, reversed(ids[0], ids[1], ids[2], ids[3], ids[4], ids[5])},
		{"action exact", url.Values{"action": {"kill.engage"}}, []string{ids[0]}},
		{"action prefix", url.Values{"action": {"kill."}}, reversed(ids[0], ids[1])},
		{"action prefix underscore is literal", url.Values{"action": {"agent_run."}}, []string{ids[4]}},
		{"outcome", url.Values{"outcome": {"denied"}}, reversed(ids[1], ids[4])},
		{"resource", url.Values{"resource": {"agent_run"}}, reversed(ids[3], ids[4])},
		{"person, all three framings", url.Values{"actor_principal_id": {strings.ToUpper(filterPerson)}}, reversed(ids[0], ids[4], ids[6])},
		{"request", url.Values{"request_id": {"req-three"}}, []string{ids[2]}},
		{"all together", url.Values{"from": {at(0)}, "to": {at(5)}, "action": {"agent_run."}, "outcome": {"denied"}, "resource": {"agent_run"},
			"actor_principal_id": {filterPerson}, "request_id": {"req-five"}}, []string{ids[4]}},
		{"all together, one field off", url.Values{"from": {at(0)}, "to": {at(5)}, "action": {"agent_run."}, "outcome": {"success"}, "resource": {"agent_run"},
			"actor_principal_id": {filterPerson}, "request_id": {"req-five"}}, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, page := readFilter(t, app, tenantOne, c.query)
			if code != http.StatusOK {
				t.Fatalf("status = %d", code)
			}
			if got := pageIDs(page); !slices.Equal(got, c.want) {
				t.Fatalf("ids = %v, want %v", got, c.want)
			}
		})
	}
	if code, _ := readFilter(t, app, tenantOne, url.Values{"action": {"kill%"}}); code != http.StatusBadRequest {
		t.Fatalf("LIKE wildcard action = %d", code)
	}
}

func TestAuditEventsActorFilterIsTenantScoped(t *testing.T) {
	_, app := filterDB(t)
	_, ids := seedTrail(t, app)
	foreign := seedFilter(t, app, tenantTwo, Event{Actor: ActorDigests(tenantTwo, filterPerson)[0], Action: "kill.engage", Resource: "kill", Outcome: "success"})
	// The bare digest carries no tenant: the same person's bare row in tenant two must still
	// stay out of tenant one's read.
	foreignBare := seedFilter(t, app, tenantTwo, Event{Actor: ActorDigests(tenantTwo, filterPerson)[2], Action: "session.refused", Resource: "session", Outcome: "deprovisioned"})
	seedFilter(t, app, tenantTwo, Event{Actor: ActorDigests(tenantTwo, filterOther)[0], Action: "kill.engage", Resource: "kill", Outcome: "success"})
	seedFilter(t, app, tenantTwo, Event{Actor: ActorDigests(tenantTwo, filterOther)[2], Action: "session.refused", Resource: "session", Outcome: "deprovisioned"})
	_, page := readFilter(t, app, tenantOne, url.Values{"actor_principal_id": {filterPerson}})
	if got := pageIDs(page); !slices.Equal(got, []string{ids[6], ids[4], ids[0]}) {
		t.Fatalf("tenant one person = %v", got)
	}
	// filterOther has rows only in tenant two: from tenant one the filter matches nothing.
	if _, page := readFilter(t, app, tenantOne, url.Values{"actor_principal_id": {filterOther}}); len(page.Items) != 0 {
		t.Fatalf("another tenant's principal matched %d items", len(page.Items))
	}
	if _, page := readFilter(t, app, tenantTwo, url.Values{"actor_principal_id": {filterPerson}}); !slices.Equal(pageIDs(page), []string{foreignBare.ID, foreign.ID}) {
		t.Fatalf("tenant two person = %v", pageIDs(page))
	}
}

func TestAuditEventsReadRowNamesFiltersOnly(t *testing.T) {
	admin, app := filterDB(t)
	base, _ := seedTrail(t, app)
	lastPayload := func() string {
		var payload string
		if err := admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'audit_events' ORDER BY sequence DESC LIMIT 1`, tenantOne).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		return payload
	}
	query := url.Values{"from": {base.Format(time.RFC3339)}, "action": {"kill."}, "actor_principal_id": {filterPerson}, "request_id": {"req-one"}}
	if code, _ := readFilter(t, app, tenantOne, query); code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	payload := lastPayload()
	var parsed map[string]string
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil || len(parsed) != 1 || parsed["filters"] != "action,actor_principal_id,from,request_id,to" {
		t.Fatalf("audit.read payload = %s", payload)
	}
	for _, value := range []string{filterPerson, "kill.", "req-one", "01999999", base.Format("2006-01-02")} {
		if strings.Contains(payload, value) {
			t.Fatalf("audit.read payload carries %q: %s", value, payload)
		}
	}
	if uuidValue.MatchString(payload) {
		t.Fatalf("audit.read payload carries a UUID: %s", payload)
	}
	if code, _ := readFilter(t, app, tenantOne, url.Values{}); code != http.StatusOK || lastPayload() != `{"filters":"none"}` {
		t.Fatalf("unfiltered audit.read payload = %s", lastPayload())
	}
}

func TestAuditEventsItemsCarrySequence(t *testing.T) {
	admin, app := filterDB(t)
	seedTrail(t, app)
	_, page := readFilter(t, app, tenantOne, url.Values{"limit": {"10"}})
	if len(page.Items) < 6 {
		t.Fatalf("items = %d", len(page.Items))
	}
	for i, item := range page.Items {
		var sequence int64
		if err := admin.QueryRow("SELECT sequence FROM audit_events WHERE id = $1", item.ID).Scan(&sequence); err != nil {
			t.Fatal(err)
		}
		if item.Sequence < 1 || item.Sequence != sequence {
			t.Fatalf("item %s sequence = %d, stored %d", item.ID, item.Sequence, sequence)
		}
		if i > 0 && item.Sequence >= page.Items[i-1].Sequence {
			t.Fatalf("sequence not descending at %d: %d after %d", i, item.Sequence, page.Items[i-1].Sequence)
		}
	}
}

func TestAuditEventsCursorKeepsFilters(t *testing.T) {
	_, app := filterDB(t)
	var denied []string
	for i := 0; i < 10; i++ {
		outcome := "success"
		if i%2 == 0 {
			outcome = "denied"
		}
		e := seedFilter(t, app, tenantOne, Event{Actor: "system:fixture", Action: "agent_run.step", Resource: "agent_run", Outcome: outcome})
		if outcome == "denied" {
			denied = append([]string{e.ID}, denied...)
		}
	}
	var got []string
	var last int64
	cursor := ""
	for pages := 0; pages < 5; pages++ {
		query := url.Values{"outcome": {"denied"}, "limit": {"2"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		code, page := readFilter(t, app, tenantOne, query)
		if code != http.StatusOK {
			t.Fatalf("page %d status = %d", pages, code)
		}
		for _, item := range page.Items {
			if item.Outcome != "denied" || (last != 0 && item.Sequence >= last) {
				t.Fatalf("page %d item %+v after sequence %d", pages, item, last)
			}
			last = item.Sequence
			got = append(got, item.ID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if !slices.Equal(got, denied) {
		t.Fatalf("paged ids = %v, want %v", got, denied)
	}
	// A cursor read with other filters pages the same chain position: only older matching rows.
	_, first := readFilter(t, app, tenantOne, url.Values{"outcome": {"denied"}, "limit": {"2"}})
	_, other := readFilter(t, app, tenantOne, url.Values{"outcome": {"success"}, "cursor": {first.NextCursor}})
	for _, item := range other.Items {
		if item.Outcome != "success" || item.Sequence >= first.Items[1].Sequence {
			t.Fatalf("changed-filter page item %+v not before cursor %d", item, first.Items[1].Sequence)
		}
	}
	if len(other.Items) != 3 {
		t.Fatalf("changed-filter page = %d items, want 3", len(other.Items))
	}
}
