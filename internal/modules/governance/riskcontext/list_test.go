package riskcontext

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// unit tests of GET /v1/risk/context/proposals against the in-memory store: who may
// list, what is refused before storage is read, the cursor, and that the list holds the
// objects the propose, approve and reject routes returned. riskcontext_list_integration_test.go
// repeats the contract against Postgres, with tenant isolation.

const proposalsPath = "/v1/risk/context/proposals"

// badProposalQueries are refused with 400 whatever the tenant holds.
var badProposalQueries = map[string]string{
	"unknown_parameter":  "?kind=trust",
	"tenant_parameter":   "?tenant_id=" + tenantB,
	"repeated_limit":     "?limit=10&limit=10",
	"repeated_state":     "?state=pending&state=approved",
	"repeated_cursor":    "?cursor=a&cursor=b",
	"limit_zero":         "?limit=0",
	"limit_negative":     "?limit=-1",
	"limit_above_max":    "?limit=201",
	"limit_not_a_number": "?limit=ten",
	"limit_signed":       "?limit=%2B5",
	"limit_padded":       "?limit=05",
	"limit_fraction":     "?limit=1.5",
	"unknown_state":      "?state=open",
	"state_case":         "?state=Pending",
	"state_list":         "?state=pending,approved",
	"cursor_not_base64":  "?cursor=%21%21%21",
	"cursor_garbage":     "?cursor=" + base64.RawURLEncoding.EncodeToString([]byte("v1.1.x")),
	"cursor_too_long":    "?cursor=" + strings.Repeat("A", 200),
	"unparseable_query":  "?limit=%zz",
}

type proposalPage struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

func (h *harness) list(c caller, query string) proposalPage {
	h.t.Helper()
	rec := h.do(c, http.MethodGet, proposalsPath+query, "")
	mustStatus(h.t, rec, http.StatusOK, "")
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		h.t.Fatalf("headers = %v", rec.Header())
	}
	var page proposalPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || page.Items == nil {
		h.t.Fatalf("page = %s (%v)", rec.Body, err)
	}
	return page
}

// listAll follows next_cursor to the end and returns every id in the order served.
func (h *harness) listAll(c caller, query string, limit int) (ids []string, pages int) {
	h.t.Helper()
	sep := "?"
	if query != "" {
		sep = "&"
	}
	cursor := ""
	for {
		q := query + sep + "limit=" + strconv.Itoa(limit)
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		page := h.list(c, q)
		pages++
		if len(page.Items) > limit || (page.NextCursor != nil && len(page.Items) != limit) {
			h.t.Fatalf("page %d of %q holds %d items with limit %d (next_cursor set: %v)", pages, query, len(page.Items), limit, page.NextCursor != nil)
		}
		ids = append(ids, proposalIDs(page.Items)...)
		if page.NextCursor == nil {
			return ids, pages
		}
		if cursor = *page.NextCursor; cursor == "" || pages > 100 {
			h.t.Fatalf("paging of %q does not end (page %d)", query, pages)
		}
	}
}

func proposalIDs(items []map[string]any) []string {
	ids := make([]string, 0, len(items))
	for _, item := range items {
		id, _ := item["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

func asObject(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body = %s (%v)", rec.Body, err)
	}
	return out
}

func TestProposalListRefusals(t *testing.T) {
	h := newHarness(t, true)
	if _, rec := h.propose(human(alice, "list-ref-1"), trustBody(agent1, 50, 0)); rec.Code != http.StatusCreated {
		t.Fatalf("propose = %d", rec.Code)
	}

	// The same callers the deciding routes refuse, with the same answers.
	service, agent, reviewer, auditor := human(alice, ""), human(alice, ""), human(alice, ""), human(alice, "")
	service.kind, agent.kind = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
	reviewer.role, auditor.role = "reviewer", "auditor"
	for name, c := range map[string]struct {
		who    caller
		status int
		detail string
	}{
		"service_principal": {service, http.StatusForbidden, ReasonHumanOnly},
		"agent_principal":   {agent, http.StatusForbidden, ReasonHumanOnly},
		"reviewer":          {reviewer, http.StatusForbidden, ""},
		"auditor":           {auditor, http.StatusForbidden, ""},
	} {
		list := h.do(c.who, http.MethodGet, proposalsPath, "")
		mustStatus(t, list, c.status, c.detail)
		decide := h.do(c.who, http.MethodPost, rejectPath(missing), "")
		mustStatus(t, decide, c.status, c.detail)
		if list.Body.String() != decide.Body.String() {
			t.Fatalf("%s: the list refuses with %s, a decision with %s", name, list.Body, decide.Body)
		}
		// A caller without access learns nothing about the parameters: the refusal comes first.
		mustStatus(t, h.do(c.who, http.MethodGet, proposalsPath+"?limit=0", ""), c.status, c.detail)
	}
	// No identity at all: 401.
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, proposalsPath, nil))
	mustStatus(t, rec, http.StatusUnauthorized, "")

	// Every role that holds agent.manage may list, as it may propose (approving needs
	// riskcontext.approve); no Idempotency-Key is needed.
	for _, role := range []string{"operator", "admin", "agent-owner"} {
		c := human(carol, "")
		c.role = role
		if page := h.list(c, ""); len(page.Items) != 1 {
			t.Fatalf("role %s lists %d proposals, want 1", role, len(page.Items))
		}
	}

	for name, query := range badProposalQueries {
		t.Run(name, func(t *testing.T) {
			mustStatus(t, h.do(human(bob, ""), http.MethodGet, proposalsPath+query, ""), http.StatusBadRequest, "")
		})
	}
	// A cursor issued to another tenant is refused, not read as a position.
	foreign := encodeProposalCursor(tenantB, t0, agent1)
	mustStatus(t, h.do(human(bob, ""), http.MethodGet, proposalsPath+"?cursor="+foreign, ""), http.StatusBadRequest, "")
	// An empty value is an absent parameter.
	if page := h.list(human(bob, ""), "?state=&limit=&cursor="); len(page.Items) != 1 {
		t.Fatalf("blank parameters list %d proposals, want 1", len(page.Items))
	}
	// The service refuses what the handler would never pass.
	for _, f := range []ProposalFilter{{Limit: MaxProposalPage + 1}, {Limit: -1}, {State: "open"}} {
		if _, err := h.svc.ListProposals(human(bob, "").ctx(t), f); err != ErrInvalid {
			t.Fatalf("ListProposals(%+v) = %v, want ErrInvalid", f, err)
		}
	}
}

// The unit harness's clock stands still, so every proposal here shares one created_at: the
// order and every page boundary rest on the id alone.
func TestProposalListPagesAndFilters(t *testing.T) {
	h := newHarness(t, true)
	want := map[string]map[string]any{} // id -> the object the last route to touch it returned
	var ids []string
	for i := 0; i < 7; i++ {
		p, rec := h.propose(human(alice, "list-page-"+strconv.Itoa(i)), trustBody(agent1, 10+i, 0))
		mustStatus(t, rec, http.StatusCreated, "")
		want[p.ID] = asObject(t, rec)
		ids = append([]string{p.ID}, ids...) // the harness ids ascend, so newest first is the reverse
	}
	approved := h.do(human(bob, ""), http.MethodPost, approvePath(ids[6]), "")
	mustStatus(t, approved, http.StatusOK, "")
	want[ids[6]] = asObject(t, approved)
	rejected := h.do(human(alice, ""), http.MethodPost, rejectPath(ids[2]), "")
	mustStatus(t, rejected, http.StatusOK, "")
	want[ids[2]] = asObject(t, rejected)

	page := h.list(human(carol, ""), "")
	if !reflect.DeepEqual(proposalIDs(page.Items), ids) || page.NextCursor != nil {
		t.Fatalf("list = %v, want %v", proposalIDs(page.Items), ids)
	}
	for _, item := range page.Items {
		if !reflect.DeepEqual(item, want[item["id"].(string)]) {
			t.Fatalf("list item differs from what its route returned:\n list  %v\n route %v", item, want[item["id"].(string)])
		}
	}
	for limit, wantPages := range map[int]int{1: 7, 2: 4, 3: 3, 6: 2, 7: 1, 8: 1} {
		if got, pages := h.listAll(human(carol, ""), "", limit); !reflect.DeepEqual(got, ids) || pages != wantPages {
			t.Fatalf("limit %d: %d pages %v, want %d pages %v", limit, pages, got, wantPages, ids)
		}
	}
	for state, wantIDs := range map[string][]string{
		StatePending:  {ids[0], ids[1], ids[3], ids[4], ids[5]},
		StateApproved: {ids[6]},
		StateRejected: {ids[2]},
		StateExpired:  {},
	} {
		if got, _ := h.listAll(human(carol, ""), "?state="+state, 2); !reflect.DeepEqual(got, wantIDs) && (len(got) != 0 || len(wantIDs) != 0) {
			t.Fatalf("state=%s = %v, want %v", state, got, wantIDs)
		}
	}
	// Reading wrote nothing.
	if n := len(h.store.st.audits); n != 9 {
		t.Fatalf("audit rows = %d, want the 7 proposals and 2 decisions only", n)
	}
}

func TestProposalCursor(t *testing.T) {
	at := t0.Add(123456000)
	cursor := encodeProposalCursor(tenantA, at, agent1)
	gotAt, gotID, err := decodeProposalCursor(tenantA, cursor)
	if err != nil || !gotAt.Equal(at) || gotID != agent1 {
		t.Fatalf("round trip = %v %s %v", gotAt, gotID, err)
	}
	if _, _, err = decodeProposalCursor(tenantB, cursor); err != ErrInvalid {
		t.Fatalf("another tenant's cursor = %v, want ErrInvalid", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(cursor)
	parts := strings.Split(string(raw), ".")
	for name, tampered := range map[string][]string{
		"other_id":      {parts[0], parts[1], agent2, parts[3]},
		"other_instant": {parts[0], "1", parts[2], parts[3]},
		"other_version": {"v2", parts[1], parts[2], parts[3]},
		"no_binding":    {parts[0], parts[1], parts[2]},
		"zero_instant":  {parts[0], "0", parts[2], proposalCursorBinding(tenantA, "0", parts[2])},
		"padded":        {parts[0], "0" + parts[1], parts[2], proposalCursorBinding(tenantA, "0"+parts[1], parts[2])},
		"not_an_id":     {parts[0], parts[1], "x", proposalCursorBinding(tenantA, parts[1], "x")},
	} {
		if _, _, err = decodeProposalCursor(tenantA, base64.RawURLEncoding.EncodeToString([]byte(strings.Join(tampered, ".")))); err != ErrInvalid {
			t.Fatalf("%s cursor = %v, want ErrInvalid", name, err)
		}
	}
	if len(cursor) > 160 {
		t.Fatalf("a cursor is %d characters, above what decodeProposalCursor accepts", len(cursor))
	}
}
