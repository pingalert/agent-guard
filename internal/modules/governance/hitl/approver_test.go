package hitl

import (
	"errors"
	"slices"
	"testing"
)

// TestCountedAs: the id under which an approver is counted, and whether admitApprover admits them. No database.
func TestCountedAs(t *testing.T) {
	const requester, sponsor, entry, other, acting = viewRequester, viewOwner, viewCoOne, viewCoTwo, viewDecider
	listed, unlisted := owners{ids: []string{sponsor}, listed: true}, owners{ids: []string{sponsor}}
	cases := []struct {
		name    string
		owners  owners
		id      string
		entries []string
		want    string
		err     error
	}{
		{"another person", listed, acting, []string{entry}, entry, nil},
		{"the sponsor by entry", listed, acting, []string{sponsor}, sponsor, errApproverIsSponsor},
		{"the sponsor by a second entry", listed, acting, []string{entry, sponsor}, sponsor, errApproverIsSponsor},
		{"the sponsor by entry, other case", listed, acting, []string{"01999999-0000-7000-8000-0000000000E1"}, sponsor, errApproverIsSponsor},
		{"the sponsor by the acting id", unlisted, sponsor, nil, sponsor, errApproverIsSponsor},
		{"the second sponsor", owners{ids: []string{other, sponsor}, listed: true}, acting, []string{entry, sponsor}, sponsor, errApproverIsSponsor},
		{"not in the directory, a listed sponsor", listed, acting, nil, sponsor, errApproverUnknown},
		{"not in the directory, no listed sponsor", unlisted, acting, nil, acting, nil},
		{"no sponsor found", owners{}, acting, []string{entry}, requester, ErrUnavailable},
		{"the requester by the acting id", listed, requester, []string{entry}, requester, ErrForbidden},
		{"the requester by entry", listed, acting, []string{requester}, requester, ErrForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := countedAs(requester, c.owners, c.id, c.entries); got != c.want {
				t.Fatalf("counted as %s, want %s", got, c.want)
			}
			err := admitApprover(requester, c.owners, c.id, c.entries)
			if !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
				t.Fatalf("admitApprover = %v, want %v", err, c.err)
			}
			if _, reason := approverError(err); (reason != "") != (c.err == errApproverIsSponsor || c.err == errApproverUnknown) {
				t.Fatalf("reason %q for %v", reason, err)
			}
		})
	}
	if got := countedAs(requester, listed, "", nil); got != "" {
		t.Fatalf("an empty id is counted as %q", got)
	}
}

// TestSharedEntryCountsOnce: two sign-ins whose recorded entries overlap are one person, whichever entry each found
// first; two who share none are two; and an overlap never makes a sponsor count.
func TestSharedEntryCountsOnce(t *testing.T) {
	const requester, sponsor, one, two = viewRequester, viewOwner, viewCoOne, viewCoTwo
	const first, second = "01999999-0000-7000-8000-0000000c0011", "01999999-0000-7000-8000-0000000c0012"
	o := owners{ids: []string{sponsor}, listed: true}
	for name, c := range map[string]struct {
		first, second []string
		want          int
	}{
		"no entry in common":         {[]string{one}, []string{two}, 2},
		"one in common":              {[]string{one, two}, []string{two}, 1},
		"one in common, other order": {[]string{two}, []string{one, two}, 1},
		"the sponsor's in common":    {[]string{one, sponsor}, []string{two, sponsor}, 0},
	} {
		co, decider := countedApprovers(requester, o, []string{first}, second, identities{first: c.first, second: c.second})
		if got := qualifyingApprovers(requester, o.ids, append(slices.Clone(co), decider)); got != c.want {
			t.Errorf("%s: %d approvers counted, want %d", name, got, c.want)
		}
	}
}
