package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

// forgottenLogin is a principal only the session store holds.
const forgottenLogin = "01900000-0000-7000-8000-0000000001c2"

// recordedLogins is identity.LoginRecords in memory: "<tenant> <issuer> <subject>" to the principal.
// entries holds OfEntry's answers for "<tenant> <entry> <configured issuer> <external ids>".
type recordedLogins struct {
	rows    map[string]string
	entries map[string]identity.EntryLogins
	err     error
}

func (r recordedLogins) Record(context.Context, identity.LoginIdentity, string) (string, error) {
	return "", errors.New("not used")
}

func (r recordedLogins) Recorded(_ context.Context, tenantID, issuer, subject string) (string, bool, error) {
	id, found := r.rows[tenantID+" "+issuer+" "+subject]
	return id, found, r.err
}

func (r recordedLogins) OfEntry(_ context.Context, tenantID, entryID, issuer string, externalIDs []string) (identity.EntryLogins, error) {
	return r.entries[tenantID+" "+entryID+" "+issuer+" "+strings.Join(externalIDs, ",")], r.err
}

// TestPersonFoundAfterTheSessionStoreForgot: the admin's session list and the deprovision find a person's sessions
// from the database record when the session store no longer holds the principal, in the person's own tenant only.
func TestPersonFoundAfterTheSessionStoreForgot(t *testing.T) {
	list := "/v1/principals/" + personSCIM + "/sessions"
	for name, c := range map[string]struct {
		logins recordedLogins
		status int
		items  int
	}{
		"recorded":                 {recordedLogins{rows: map[string]string{tenantA + " " + personIssuer + " " + personSubject: personLogin}}, http.StatusOK, 2},
		"recorded in tenant B":     {recordedLogins{rows: map[string]string{tenantB + " " + personIssuer + " " + personSubject: personLogin}}, http.StatusOK, 0},
		"the database cannot tell": {recordedLogins{err: identity.ErrUnavailable}, http.StatusServiceUnavailable, 0},
	} {
		comp, sessions := adminComposition(t, func(d *deps) { d.login.Logins = c.logins })
		sessions.opaque[identity.LoginPrincipalKey(personIssuer, personSubject)] = "" // no principal
		w := do(comp.handler, adminRequest("admin", http.MethodGet, list, ""))
		var body struct {
			Items []identity.SessionView `json:"items"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != c.status || len(body.Items) != c.items {
			t.Errorf("%s: %d with %d sessions, want %d with %d", name, w.Code, len(body.Items), c.status, c.items)
		}
	}
}

// TestDeprovisionReadsTheRecordFirst: the record wins over the session store, and a person not recorded yet is still
// found in the store.
func TestDeprovisionReadsTheRecordFirst(t *testing.T) {
	store := opaqueStore{values: map[string]string{identity.LoginPrincipalKey(personIssuer, personSubject): forgottenLogin}}
	logins := recordedLogins{rows: map[string]string{cascadeTenant + " " + personIssuer + " " + personSubject: personLogin}}
	d := &deps{cfg: config{oidcIssuer: personIssuer + "/"}, scimRevoker: noRevoker{}, sessions: store, login: identity.Deps{Logins: logins}}
	resolve := func() (string, error) {
		sd, err := d.scimHandlerDeps()
		if err != nil {
			t.Fatal(err)
		}
		return sd.Logins.LoginPrincipal(context.Background(), cascadeTenant, personSubject)
	}
	if got, err := resolve(); err != nil || got != personLogin {
		t.Fatalf("the deprovision reaches %q %v, recorded %s", got, err, personLogin)
	}
	d.login.Logins = recordedLogins{}
	if got, err := resolve(); err != nil || got != forgottenLogin {
		t.Fatalf("a person not recorded yet: %q %v, want %s from the session store", got, err, forgottenLogin)
	}
	d.login.Logins = recordedLogins{err: identity.ErrUnavailable}
	if got, err := resolve(); !errors.Is(err, scim.ErrUnavailable) || got != "" {
		t.Fatalf("the database cannot tell: %q %v, want ErrUnavailable", got, err)
	}
}

// TestSignInsAreRecordedWithADatabase: /auth records sign-ins in the database when there is one, and only then.
func TestSignInsAreRecordedWithADatabase(t *testing.T) {
	_, with, _ := testComposition(t, nil)
	if _, ok := with.identityDeps().Logins.(*identity.PostgresLogins); !ok {
		t.Fatalf("with a database sign-ins are recorded by %T", with.identityDeps().Logins)
	}
	m := newCompositionMetrics()
	counted := &deps{metrics: m, db: with.db}
	if err := counted.registerCompletionMetrics(); err != nil {
		t.Fatal(err)
	}
	results := counted.identityDeps().LoginRecorded
	if results == nil {
		t.Fatal("sign-ins are not counted")
	}
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	series := 0
	for _, f := range families {
		if f.GetName() == "control_api_login_records_total" {
			series = len(f.GetMetric())
		}
	}
	if series != 3 {
		t.Fatalf("control_api_login_records_total starts with %d results, want ok, failed and differs", series)
	}
	results("differs")
	for result, want := range map[string]float64{"ok": 0, "failed": 0, "differs": 1} {
		if got := metricValue(t, m, "control_api_login_records_total", "result", result); got != want {
			t.Fatalf("control_api_login_records_total{result=%q} = %v, want %v", result, got, want)
		}
	}
	_, without, _ := testComposition(t, func(d *deps) { d.db = nil })
	if without.identityDeps().Logins != nil {
		t.Fatalf("without a database sign-ins are recorded by %T, want nil", without.identityDeps().Logins)
	}
}

// TestEntryLoginsAreResolvedTogether: the logins of an entry are, for each external id in its order, the recorded one or
// the one only the session store holds, then the recorded ones of other issuers, each once; a login that is proven is not
// unclear; at most 100 are taken; and a store that cannot answer is an error, never "none". The session store's key has
// no tenant: a tenant without a record of its own gets the id that the subject has in another one.
func TestEntryLoginsAreResolvedTogether(t *testing.T) {
	const (
		entry     = "01900000-0000-7000-8000-0000000001c3"
		otherSub  = "placeholder-subject-two"
		earlier   = "01900000-0000-7000-8000-0000000001c4"
		undecided = "01900000-0000-7000-8000-0000000001c5"
	)
	store := opaqueStore{values: map[string]string{identity.LoginPrincipalKey(personIssuer, personSubject): earlier, identity.LoginPrincipalKey(personIssuer, otherSub): forgottenLogin}}
	asked := cascadeTenant + " " + entry + " " + personIssuer + " " + personSubject + "," + otherSub
	logins := recordedLogins{rows: map[string]string{cascadeTenant + " " + personIssuer + " " + personSubject: personLogin},
		entries: map[string]identity.EntryLogins{asked: {Theirs: []string{earlier, personLogin}, Unclear: []string{undecided, forgottenLogin}}}}
	resolver := loginResolver{records: logins, store: store, issuer: personIssuer}
	resolve := func(tenant string) (scim.EntryLogins, error) {
		return resolver.EntryLogins(context.Background(), tenant, entry, []string{personSubject, otherSub})
	}
	got, err := resolve(cascadeTenant)
	if err != nil || !slices.Equal(got.Theirs, []string{personLogin, forgottenLogin, earlier}) || !slices.Equal(got.Unclear, []string{undecided}) {
		t.Errorf("the entry's logins are %+v (%v)", got, err)
	}
	if got, err = resolve(tenantB); err != nil || !slices.Equal(got.Theirs, []string{earlier, forgottenLogin}) || len(got.Unclear) != 0 {
		t.Errorf("a tenant without a record gets the logins %+v (%v), want the ids the session store holds for the subjects", got, err)
	}
	many := make([]string, 0, 100)
	for i := range 100 {
		many = append(many, fmt.Sprintf("01900000-0000-7000-8000-0000000002%02x", i))
	}
	logins.entries[asked] = identity.EntryLogins{Theirs: many}
	if got, err = resolve(cascadeTenant); err != nil || len(got.Theirs) != 100 || got.Theirs[0] != personLogin {
		t.Errorf("of 102 logins %d are taken (%v), want 100", len(got.Theirs), err)
	}
	resolver.records = failingEntries{logins}
	if got, err = resolve(cascadeTenant); !errors.Is(err, scim.ErrUnavailable) || len(got.Theirs)+len(got.Unclear) != 0 {
		t.Errorf("the entry's sign-ins cannot be read: %+v (%v), want unavailable", got, err)
	}
	resolver.records = nil
	if got, err = resolve(cascadeTenant); err != nil || !slices.Equal(got.Theirs, []string{earlier, forgottenLogin}) {
		t.Errorf("without a database the logins are %+v (%v), want the session store's", got, err)
	}
}

// failingEntries answers for a single sign-in but not for an entry.
type failingEntries struct{ recordedLogins }

func (failingEntries) OfEntry(context.Context, string, string, string, []string) (identity.EntryLogins, error) {
	return identity.EntryLogins{}, identity.ErrUnavailable
}

// TestDeprovisionLoginsAreTold: each committed deprovision counts its covered and unclear logins, and a person without
// either as none; unclear ones also write one warning, with numbers and nothing else. Every series is there from the
// start, so that an alert sees the first one.
func TestDeprovisionLoginsAreTold(t *testing.T) {
	logs := &strings.Builder{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	m := newCompositionMetrics()
	sink := scimAuditSink{metrics: m}
	want := func(when string, covered, unclear, none float64) {
		t.Helper()
		for result, want := range map[string]float64{"covered": covered, "unclear": unclear, "none": none} {
			if got := metricValue(t, m, "control_api_scim_deprovision_logins_total", "result", result); got != want {
				t.Errorf("%s: %s = %v, want %v", when, result, got, want)
			}
		}
	}
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	series := 0
	for _, f := range families {
		if f.GetName() == "control_api_scim_deprovision_logins_total" {
			series = len(f.GetMetric())
		}
	}
	if series != 3 {
		t.Errorf("%d series at the start, want covered, unclear and none", series)
	}
	sink.count(2, 0)
	want("two logins", 2, 0, 0)
	sink.count(0, 0)
	want("no login", 2, 0, 1)
	if logs.String() != "" {
		t.Errorf("logged %q with nothing to decide", logs)
	}
	sink.count(1, 3)
	sink.count(0, 1)
	want("unclear logins", 3, 4, 1)
	if got, line := logs.String(), "level=WARN msg=identity.deprovision_logins_unclear covered=1 unclear=3\nlevel=WARN msg=identity.deprovision_logins_unclear covered=0 unclear=1\n"; got != line {
		t.Errorf("logged %q, want %q", got, line)
	}
	scimAuditSink{}.count(1, 1) // without metrics
}
