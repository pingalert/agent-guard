//go:build integration

package riskcontext

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"sort"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// integration (PostgreSQL 18.6, forced RLS, the tenancy_app role; the fixture of
// riskcontext_integration_test.go): GET /v1/risk/context/proposals returns the objects the
// propose, approve and reject routes returned, newest first, across page boundaries that
// fall inside a run of equal timestamps; each state filter; tenant isolation, including
// another tenant's cursor; the principal, capability and pack checks; bad parameters; the
// JSON shape; and that the read writes nothing. The two tenants are made for this test, so
// the counts are exact whatever the other tests left in the shared database.
func TestProposalListAgainstPostgres(t *testing.T) {
	h := newPGHarness(t)
	hh := h.harness()
	tenantX, tenantY := newUUID(t), newUUID(t)
	in := func(tenant, principal, k string) caller {
		c := human(principal, k)
		c.tenant = tenant
		return c
	}
	base := h.now.Truncate(time.Microsecond)
	at := func(d time.Duration) { h.now = base.Add(d) }
	t.Cleanup(func() { h.now = base })

	type made struct {
		id      string
		created time.Time
		state   string
		object  map[string]any // what the last route to touch it returned; nil for the expired one
	}
	var rows []made
	propose := func(tenant string, offset time.Duration, body string) made {
		t.Helper()
		at(offset)
		p, rec := hh.propose(in(tenant, alice, key(t, "list")), body)
		mustStatus(t, rec, http.StatusCreated, "")
		return made{id: p.ID, created: p.CreatedAt, state: StatePending, object: asObject(t, rec)}
	}
	decide := func(m *made, offset time.Duration, who, path, state string) {
		t.Helper()
		at(offset)
		rec := hh.do(in(tenantX, who, ""), http.MethodPost, path, "")
		mustStatus(t, rec, http.StatusOK, "")
		m.state, m.object = state, asObject(t, rec)
	}

	agentX1, agentX2 := seedAgent(t, h.fx.app, tenantX), seedAgent(t, h.fx.app, tenantX)
	toolX := seedTool(t, h.fx.app, tenantX, uniqueTool(t, "list.fixture"), 2)

	// Tenant X: nine proposals in every state, five of them made in the same microsecond.
	expired := propose(tenantX, -10*24*time.Hour, trustBody(agentX1, 50, 0))
	at(0) // past its seven days: the attempt records it as expired and is refused
	mustStatus(t, hh.do(in(tenantX, bob, ""), http.MethodPost, approvePath(expired.id), ""), http.StatusPreconditionFailed, ReasonExpired)
	expired.state, expired.object = StateExpired, nil
	rows = append(rows, expired)
	for value := 10; value <= 50; value += 10 {
		rows = append(rows, propose(tenantX, -time.Hour, trustBody(agentX2, value, 0)))
	}
	approved := propose(tenantX, -30*time.Minute, blastBody(toolX, 1, 2, 0))
	decide(&approved, -29*time.Minute, bob, approvePath(approved.id), StateApproved)
	rows = append(rows, approved)
	rejected := propose(tenantX, -20*time.Minute, blastBody(toolX, 2, 3, 0))
	decide(&rejected, -19*time.Minute, alice, rejectPath(rejected.id), StateRejected) // the proposer may reject her own
	rows = append(rows, rejected)
	rows = append(rows, propose(tenantX, -10*time.Minute, trustBody(agentX1, 70, 0)))

	// Tenant Y: three proposals, one in the same microsecond as tenant X's five.
	agentY := seedAgent(t, h.fx.app, tenantY)
	other := []made{propose(tenantY, -time.Hour, trustBody(agentY, 1, 0)), propose(tenantY, -5*time.Minute, trustBody(agentY, 2, 0)), propose(tenantY, 0, trustBody(agentY, 3, 0))}
	at(0)

	// Newest first: created_at descending, then id descending (uuid order is the order of
	// its canonical lowercase text).
	order := func(all []made, state string) []string {
		sorted := append([]made(nil), all...)
		sort.Slice(sorted, func(i, j int) bool {
			if !sorted[i].created.Equal(sorted[j].created) {
				return sorted[i].created.After(sorted[j].created)
			}
			return sorted[i].id > sorted[j].id
		})
		ids := []string{}
		for _, row := range sorted {
			if state == "" || row.state == state {
				ids = append(ids, row.id)
			}
		}
		return ids
	}
	wantX, wantY := order(rows, ""), order(other, "")
	carolX, carolY := in(tenantX, carol, ""), in(tenantY, carol, "")
	all := func(c caller, query string, limit int) []string {
		ids, _ := hh.listAll(c, query, limit)
		if ids == nil {
			ids = []string{}
		}
		return ids
	}

	t.Run("same_objects_as_the_deciding_routes_newest_first", func(t *testing.T) {
		page := hh.list(carolX, "")
		if !reflect.DeepEqual(proposalIDs(page.Items), wantX) || page.NextCursor != nil || len(wantX) != 9 {
			t.Fatalf("list = %v (next %v), want %v", proposalIDs(page.Items), page.NextCursor, wantX)
		}
		byID := map[string]made{}
		for _, row := range rows {
			byID[row.id] = row
		}
		for _, item := range page.Items {
			row := byID[item["id"].(string)]
			if item["state"] != row.state {
				t.Fatalf("proposal %s state = %v, want %s", row.id, item["state"], row.state)
			}
			if row.object != nil {
				if !reflect.DeepEqual(item, row.object) {
					t.Fatalf("list item differs from what its route returned:\n list  %v\n route %v", item, row.object)
				}
				continue
			}
			// The expired one: no route returned it; it has a decision time and no decider.
			if item["decided_by"] != nil || item["decided_at"] == nil || item["proposed_by"] != alice || item["subject"] != agentX1 {
				t.Fatalf("expired proposal = %v", item)
			}
		}
	})

	t.Run("json_shape", func(t *testing.T) {
		rec := hh.do(carolX, http.MethodGet, proposalsPath+"?limit=3", "")
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil || len(envelope) != 2 || envelope["items"] == nil || envelope["next_cursor"] == nil {
			t.Fatalf("envelope = %s (%v)", rec.Body, err)
		}
		fields := []string{"id", "kind", "subject", "value", "base_revision", "state", "proposed_by", "decided_by", "created_at", "expires_at", "decided_at"}
		for _, item := range hh.list(carolX, "").Items {
			if len(item) != len(fields) {
				t.Fatalf("item has %d fields, want the %d of a Proposal: %v", len(item), len(fields), item)
			}
			for _, field := range fields {
				if _, ok := item[field]; !ok {
					t.Fatalf("item lacks %q: %v", field, item)
				}
			}
		}
		// A tenant with no proposal: an empty array and a null cursor, never null items.
		empty := hh.do(in(newUUID(t), carol, ""), http.MethodGet, proposalsPath, "")
		if empty.Code != http.StatusOK || empty.Body.String() != `{"items":[],"next_cursor":null}`+"\n" {
			t.Fatalf("empty tenant = %d %q", empty.Code, empty.Body.String())
		}
	})

	t.Run("paging_across_equal_timestamps", func(t *testing.T) {
		// The five proposals of one microsecond are the 4th to the 8th of the list: limits 2,
		// 3, 4, 5 and 6 each put a page boundary between two of them.
		for limit, wantPages := range map[int]int{1: 9, 2: 5, 3: 3, 4: 3, 5: 2, 6: 2, 8: 2, 9: 1, 10: 1, 200: 1} {
			ids, pages := hh.listAll(carolX, "", limit)
			if !reflect.DeepEqual(ids, wantX) || pages != wantPages {
				t.Fatalf("limit %d: %d pages %v, want %d pages %v", limit, pages, ids, wantPages, wantX)
			}
		}
		same := 0
		for _, row := range rows {
			if row.created.Equal(base.Add(-time.Hour)) {
				same++
			}
		}
		if same != 5 {
			t.Fatalf("%d proposals share one created_at, want 5", same)
		}
	})

	t.Run("state_filter", func(t *testing.T) {
		seen := 0
		for state, want := range map[string]int{StatePending: 6, StateApproved: 1, StateRejected: 1, StateExpired: 1} {
			page := hh.list(carolX, "?state="+state)
			if !reflect.DeepEqual(proposalIDs(page.Items), order(rows, state)) || len(page.Items) != want {
				t.Fatalf("state=%s = %v, want %v", state, proposalIDs(page.Items), order(rows, state))
			}
			for _, item := range page.Items {
				if item["state"] != state {
					t.Fatalf("state=%s served %v", state, item)
				}
			}
			seen += len(page.Items)
		}
		if seen != len(wantX) {
			t.Fatalf("the four states cover %d of %d proposals", seen, len(wantX))
		}
		// A filter pages like the whole list, boundaries inside the equal timestamps included.
		for _, limit := range []int{2, 3} {
			if ids := all(carolX, "?state="+StatePending, limit); !reflect.DeepEqual(ids, order(rows, StatePending)) {
				t.Fatalf("state=pending limit %d = %v, want %v", limit, ids, order(rows, StatePending))
			}
		}
	})

	t.Run("tenant_isolation", func(t *testing.T) {
		if ids := all(carolY, "", 2); !reflect.DeepEqual(ids, wantY) {
			t.Fatalf("tenant Y list = %v, want %v", ids, wantY)
		}
		inY := map[string]bool{}
		for _, id := range wantY {
			inY[id] = true
		}
		for _, limit := range []int{1, 200} {
			for _, id := range all(carolX, "", limit) {
				if inY[id] {
					t.Fatalf("tenant X's list serves tenant Y's proposal %s", id)
				}
			}
		}
		// Tenant Y's cursor is refused for tenant X; tenant X's own cursor at the same
		// position works.
		cursorY, cursorX := hh.list(carolY, "?limit=1").NextCursor, hh.list(carolX, "?limit=1").NextCursor
		if cursorY == nil || cursorX == nil {
			t.Fatal("first pages carry no cursor")
		}
		mustStatus(t, hh.do(carolX, http.MethodGet, proposalsPath+"?cursor="+*cursorY, ""), http.StatusBadRequest, "")
		mustStatus(t, hh.do(carolY, http.MethodGet, proposalsPath+"?cursor="+*cursorX, ""), http.StatusBadRequest, "")
		if rest := hh.list(carolX, "?cursor="+*cursorX); !reflect.DeepEqual(proposalIDs(rest.Items), wantX[1:]) {
			t.Fatalf("tenant X after its own cursor = %v, want %v", proposalIDs(rest.Items), wantX[1:])
		}
		// A hand-made cursor that names tenant Y's newest proposal, bound to tenant X, is only
		// a position in tenant X's list: it serves tenant X's older proposals and nothing of Y's.
		forged := encodeProposalCursor(tenantX, other[2].created, other[2].id)
		for _, id := range proposalIDs(hh.list(carolX, "?cursor="+forged).Items) {
			if inY[id] {
				t.Fatalf("a forged cursor served tenant Y's proposal %s", id)
			}
		}
		// The application role without a bound tenant lists nothing at all (forced RLS).
		var n int
		if err := h.fx.app.QueryRow(`SELECT count(*) FROM risk_context_proposals WHERE tenant_id IN ($1, $2)`, tenantX, tenantY).Scan(&n); err != nil || n != 0 {
			t.Fatalf("unbound session saw %d proposals (%v)", n, err)
		}
	})

	t.Run("principal_capability_and_pack", func(t *testing.T) {
		for _, role := range []string{"operator", "admin", "agent-owner"} { // every role with agent.manage, as for a proposal
			c := carolX
			c.role = role
			if page := hh.list(c, ""); len(page.Items) != len(wantX) {
				t.Fatalf("role %s lists %d proposals, want %d", role, len(page.Items), len(wantX))
			}
		}
		for _, role := range []string{"reviewer", "auditor", "security-lead"} {
			c := carolX
			c.role = role
			mustStatus(t, hh.do(c, http.MethodGet, proposalsPath, ""), http.StatusForbidden, "")
			mustStatus(t, hh.do(c, http.MethodPost, rejectPath(wantX[0]), ""), http.StatusForbidden, "")
		}
		for _, kind := range []platformv1.PrincipalTypeV1{platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT} {
			c := carolX
			c.kind = kind
			mustStatus(t, hh.do(c, http.MethodGet, proposalsPath, ""), http.StatusForbidden, ReasonHumanOnly)
		}
		// Pack off: the same 404 as any other path of the module, known or not.
		off := &harness{t: t, handler: NewHandler(NewService(h.fx.app, WithPack(func(context.Context) bool { return false })))}
		list, unknown := off.do(carolX, http.MethodGet, proposalsPath, ""), off.do(carolX, http.MethodGet, "/v1/risk/context/unknown", "")
		mustStatus(t, list, http.StatusNotFound, "")
		if list.Body.String() != unknown.Body.String() {
			t.Fatalf("pack-off 404 bodies differ: %s vs %s", list.Body, unknown.Body)
		}
	})

	t.Run("bad_parameters", func(t *testing.T) {
		for name, query := range badProposalQueries {
			if rec := hh.do(carolX, http.MethodGet, proposalsPath+query, ""); rec.Code != http.StatusBadRequest {
				t.Fatalf("%s (%s) = %d: %s", name, query, rec.Code, rec.Body)
			}
		}
	})

	t.Run("the_read_writes_nothing", func(t *testing.T) {
		count := func() int {
			return h.count(`SELECT (SELECT count(*) FROM audit_events WHERE tenant_id = $1) + (SELECT count(*) FROM outbox_events WHERE tenant_id = $1)`, tenantX)
		}
		before := count()
		hh.list(carolX, "")
		hh.list(carolX, "?state=pending&limit=1")
		if after := count(); after != before {
			t.Fatalf("reads wrote %d audit or outbox rows", after-before)
		}
	})
}
