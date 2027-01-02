package deprovision

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

const (
	unitLogin1 = "01999999-0000-7000-8000-0000000000d1"
	unitLogin2 = "01999999-0000-7000-8000-0000000000d2"
	unitLogin3 = "01999999-0000-7000-8000-0000000000d3"
	unitRow1   = "01999999-0000-7000-8000-0000000000f1"
	unitRow2   = "01999999-0000-7000-8000-0000000000f2"
)

// TestStepWalksEveryLoginOnce: the cursors a step hands to the workflow lead through every page of every login, once and
// in order; each one differs from the one before, as the workflow asks; and the first login's are the page's own, which
// is what a worker of an earlier release writes and reads.
func TestStepWalksEveryLoginOnce(t *testing.T) {
	logins := []string{unitLogin1, unitLogin2, unitLogin3}
	pages := map[string]deprovisionwf.Page{
		unitLogin1 + "/":            {Count: 2, Last: unitRow1},
		unitLogin1 + "/" + unitRow1: {Count: 1, Last: unitRow2, Done: true},
		unitLogin2 + "/":            {Done: true},
		unitLogin3 + "/":            {Count: 2, Last: unitRow1},
		unitLogin3 + "/" + unitRow1: {Done: true},
	}
	var walked, cursors []string
	cursor, count := "", 0
	for range 10 {
		i, after, err := stepLogin(logins, cursor)
		if err != nil {
			t.Fatalf("cursor %q: %v", cursor, err)
		}
		at := logins[i] + "/" + after
		walked = append(walked, at)
		page := nextPage(logins, i, pages[at])
		count += page.Count
		if page.Done {
			break
		}
		if page.Last == "" || page.Last == cursor {
			t.Fatalf("after %q the step does not advance: %+v", cursor, page)
		}
		cursor = page.Last
		cursors = append(cursors, cursor)
	}
	want := []string{unitLogin1 + "/", unitLogin1 + "/" + unitRow1, unitLogin2 + "/", unitLogin3 + "/", unitLogin3 + "/" + unitRow1}
	if !slices.Equal(walked, want) || count != 5 {
		t.Fatalf("the step walks %q with %d rows, want %q with 5", walked, count, want)
	}
	if wantCursors := []string{unitRow1, unitLogin2 + ":", unitLogin3 + ":", unitLogin3 + ":" + unitRow1}; !slices.Equal(cursors, wantCursors) {
		t.Fatalf("the cursors are %q, want %q", cursors, wantCursors)
	}
}

// TestStepRefusesACursorOfNoLogin: a cursor that names a login the row does not have, or the first one, whose cursor has
// no name, is refused: it never means "start again" or "done".
func TestStepRefusesACursorOfNoLogin(t *testing.T) {
	for _, cursor := range []string{unitLogin3 + ":", unitLogin1 + ":" + unitRow1, ":", ":" + unitRow1} {
		if i, after, err := stepLogin([]string{unitLogin1, unitLogin2}, cursor); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("cursor %q leads to login %d after %q (%v), want it refused", cursor, i, after, err)
		}
	}
}

// TestEvidenceNamesItsLogins: with at most one login and none left unclear the document is version 1, byte for byte as it
// was; else it is version 2, with the same fields and the two lists, or with a login that came back version 3, with a
// third. One procedure verifies all.
func TestEvidenceNamesItsLogins(t *testing.T) {
	signer, err := decisionlog.ParseVerdictSeed(katSeed())
	if err != nil {
		t.Fatal(err)
	}
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	for name, c := range map[string]struct {
		logins, unclear []string
		first, added    string
		returned        []string
	}{
		"none":             {nil, nil, `"login_principal_id":null,`, "", nil},
		"one":              {[]string{unitLogin1}, nil, `"login_principal_id":"` + unitLogin1 + `",`, "", nil},
		"two":              {[]string{unitLogin2, unitLogin1}, nil, `"login_principal_id":"` + unitLogin2 + `",`, `"login_principal_ids":["` + unitLogin2 + `","` + unitLogin1 + `"],` + "|" + `"unclear_login_principal_ids":[],`, nil},
		"one, one unclear": {[]string{unitLogin1}, []string{unitLogin3}, `"login_principal_id":"` + unitLogin1 + `",`, `"login_principal_ids":["` + unitLogin1 + `"],` + "|" + `"unclear_login_principal_ids":["` + unitLogin3 + `"],`, nil},
		"one unclear":      {nil, []string{unitLogin3}, `"login_principal_id":null,`, `"login_principal_ids":[],` + "|" + `"unclear_login_principal_ids":["` + unitLogin3 + `"],`, nil},
		"one, back":        {[]string{unitLogin1}, nil, `"login_principal_id":"` + unitLogin1 + `",`, `"login_principal_ids":["` + unitLogin1 + `"],` + "|" + `"unclear_login_principal_ids":[],`, []string{unitLogin1}},
		"two, one back":    {[]string{unitLogin2, unitLogin1}, nil, `"login_principal_id":"` + unitLogin2 + `",`, `"login_principal_ids":["` + unitLogin2 + `","` + unitLogin1 + `"],` + "|" + `"unclear_login_principal_ids":[],`, []string{unitLogin1}},
	} {
		ev := katEvidence()
		ev.LoginPrincipalID, ev.Steps = nil, map[string][]EvidenceItem{}
		ev.setLogins(c.logins, c.unclear, c.returned)
		canonical, err := canonicalEvidence(ev)
		if err != nil {
			t.Fatal(err)
		}
		covered, left, _ := strings.Cut(c.added, "|")
		version := "1"
		if c.added != "" {
			version = "2"
		}
		back := ""
		if c.returned != nil {
			version, back = "3", `"returned_login_principal_ids":["`+strings.Join(c.returned, `","`)+`"],`
		}
		want := `{"cascade_id":"01999999-0000-7000-8000-0000000000e1","completed_at":"2026-11-27T08:31:05.000000Z",` +
			`"deactivated_at":"2026-11-27T09:30:00.123456Z",` + c.first + covered + `"outcome":"completed",` + back +
			`"scim_principal_id":"01999999-0000-7000-8000-0000000000c1","sessions_revoked":3,"steps":{},` +
			`"tenant_id":"01999999-0000-7000-8000-0000000000a1",` + left + `"version":"` + version + `"}`
		if string(canonical) != want {
			t.Errorf("%s: the document is\n%s, want\n%s", name, canonical, want)
		}
		s, err := seal(signer, canonical)
		if err != nil {
			t.Fatal(err)
		}
		if reason := ring.VerifyBytes(EvidenceDomain, canonical, s.keyID, s.signature, time.Date(2026, 11, 27, 9, 31, 5, 0, time.UTC)); !decisionlog.VerdictValid(reason) {
			t.Errorf("%s: the evidence does not verify: %s", name, reason)
		}
	}
}

// TestRequestBoundsItsLogins: a row holds at most 100 logins of each kind, every one an id.
func TestRequestBoundsItsLogins(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		logins, unclear []string
		want            bool
	}{
		"none":             {nil, nil, true},
		"100 of each":      {slices.Repeat([]string{unitLogin1}, 100), slices.Repeat([]string{unitLogin2}, 100), true},
		"101 logins":       {slices.Repeat([]string{unitLogin1}, 101), nil, false},
		"101 unclear":      {nil, slices.Repeat([]string{unitLogin1}, 101), false},
		"not an id":        {[]string{unitLogin1, ""}, nil, false},
		"unclear is no id": {nil, []string{"nobody"}, false},
	} {
		r := Request{ID: unitRow1, TenantID: unitRow1, SCIMPrincipalID: unitRow1, DeactivatedAt: now, CreatedAt: now, Logins: c.logins, UnclearLogins: c.unclear}
		if got := r.valid(); got != c.want {
			t.Errorf("a request with %s is valid: %t, want %t", name, got, c.want)
		}
	}
}
