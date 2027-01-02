package oidc

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

// discoveryOnly serves only the issuer's discovery document, which is all Begin reads.
func discoveryOnly(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL + "/local",
			"authorization_endpoint": srv.URL + "/local/authorize",
			"token_endpoint":         srv.URL + "/local/token",
			"jwks_uri":               srv.URL + "/local/jwks",
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newScopeAdapter(t *testing.T, issuer string, extra []string) (*Adapter, error) {
	t.Helper()
	return New(Config{Issuer: issuer + "/local", ClientID: "placeholder-client", SecretName: "oidc-client-secret", ExtraScopes: extra},
		secrets.NewLocalStub(map[string][]byte{"oidc-client-secret": []byte("placeholder-client-secret")}))
}

// beginScopes runs Begin and returns every scope parameter of the authorization redirect.
func beginScopes(t *testing.T, a *Adapter) []string {
	t.Helper()
	got, err := a.Begin("placeholder-state", "placeholder-nonce", "https://console.example.invalid/auth/callback")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	loc, err := url.Parse(got.Location)
	if err != nil {
		t.Fatal(err)
	}
	return loc.Query()["scope"]
}

func TestBeginRequestsOpenIDProfileEmail(t *testing.T) {
	srv := discoveryOnly(t)
	for name, extra := range map[string][]string{"nil": nil, "empty": {}} {
		a, err := newScopeAdapter(t, srv.URL, extra)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := beginScopes(t, a); !reflect.DeepEqual(got, []string{"openid profile email"}) {
			t.Fatalf("%s: scope = %q, want exactly one \"openid profile email\"", name, got)
		}
	}
}

func TestBeginAppendsExtraScopes(t *testing.T) {
	srv := discoveryOnly(t)
	for _, tc := range []struct {
		extra []string
		want  string
	}{
		{[]string{"groups"}, "openid profile email groups"},
		{[]string{"api://agent-guard/x", "groups"}, "openid profile email api://agent-guard/x groups"},
	} {
		a, err := newScopeAdapter(t, srv.URL, tc.extra)
		if err != nil {
			t.Fatalf("%q: %v", tc.extra, err)
		}
		if got := beginScopes(t, a); !reflect.DeepEqual(got, []string{tc.want}) {
			t.Fatalf("%q: scope = %q, want %q", tc.extra, got, tc.want)
		}
	}
	// Each adapter keeps its own list: a second adapter without extras is not changed by the first.
	a, err := newScopeAdapter(t, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := beginScopes(t, a); !reflect.DeepEqual(got, []string{"openid profile email"}) {
		t.Fatalf("defaults changed by an earlier adapter: %q", got)
	}
}

// TestBeginKeepsExtraScopesInOneParameter: extra scopes holding URL syntax (& = ? # % +) stay
// inside the one scope parameter; they add no parameter, no fragment and no second value.
func TestBeginKeepsExtraScopesInOneParameter(t *testing.T) {
	srv := discoveryOnly(t)
	extra := []string{"a&prompt=none", "b=c", "d#e", "f%20g", "h+i", "j?k", "api://agent-guard/x!#[]~"}
	a, err := newScopeAdapter(t, srv.URL, extra)
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Begin("placeholder-state", "placeholder-nonce", "https://console.example.invalid/auth/callback")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := url.Parse(got.Location)
	if err != nil {
		t.Fatal(err)
	}
	if loc.Fragment != "" || loc.RawFragment != "" {
		t.Fatalf("the Location gained a fragment: %q", got.Location)
	}
	q := loc.Query()
	keys := map[string]bool{}
	for key, values := range q {
		keys[key] = true
		if len(values) != 1 {
			t.Fatalf("parameter %q has %d values: %q", key, len(values), got.Location)
		}
	}
	want := map[string]bool{"response_type": true, "client_id": true, "redirect_uri": true, "scope": true, "state": true,
		"nonce": true, "code_challenge": true, "code_challenge_method": true}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("parameters = %v, want exactly %v", keys, want)
	}
	if scope := q.Get("scope"); scope != "openid profile email "+strings.Join(extra, " ") {
		t.Fatalf("scope = %q, want the defaults and every extra scope as sent", scope)
	}
}

func TestParseExtraScopes(t *testing.T) {
	sixtyFour := strings.Repeat("s", 64)
	eight := "a,b,c,d,e,f,g,h"
	for raw, want := range map[string][]string{
		"":                           nil,
		"groups":                     {"groups"},
		"api://agent-guard/x,groups": {"api://agent-guard/x", "groups"},
		sixtyFour:                    {sixtyFour},
		eight:                        strings.Split(eight, ","),
		"api://agent-guard/x!#[]~":   {"api://agent-guard/x!#[]~"},
		"groups,Groups":              {"groups", "Groups"},
	} {
		got, err := ParseExtraScopes(raw)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, %v; want %q", raw, got, err, want)
		}
	}
	for raw, want := range map[string]error{
		" groups":         errExtraScopeInvalid,
		"groups ":         errExtraScopeInvalid,
		"gro ups":         errExtraScopeInvalid,
		"groups\t":        errExtraScopeInvalid,
		"groups\n":        errExtraScopeInvalid,
		"groups,":         errExtraScopeInvalid,
		",groups":         errExtraScopeInvalid,
		"a,,b":            errExtraScopeInvalid,
		",":               errExtraScopeInvalid,
		`gro"ups`:         errExtraScopeInvalid,
		`gro\ups`:         errExtraScopeInvalid,
		"gr\u00fcppen":    errExtraScopeInvalid,
		"gro\x7fups":      errExtraScopeInvalid,
		sixtyFour + "s":   errExtraScopeInvalid,
		eight + ",i":      errExtraScopeCount,
		"openid":          errExtraScopeDefault,
		"OpenID":          errExtraScopeDefault,
		"groups,profile":  errExtraScopeDefault,
		"email":           errExtraScopeDefault,
		"groups,groups":   errExtraScopeRepeated,
		"groups,x,groups": errExtraScopeRepeated,
	} {
		// The fixed text only: a refusal never echoes the configured value.
		got, err := ParseExtraScopes(raw)
		if !errors.Is(err, want) || err.Error() != want.Error() || got != nil {
			t.Errorf("%q: got %q, %v; want %v", raw, got, err, want)
		}
	}
}

func TestNewRefusesInvalidExtraScopes(t *testing.T) {
	srv := discoveryOnly(t)
	for _, extra := range [][]string{{""}, {"openid"}, {"two words"}, {"groups", "groups"}, strings.Split("a,b,c,d,e,f,g,h,i", ",")} {
		if a, err := newScopeAdapter(t, srv.URL, extra); err == nil || a != nil {
			t.Errorf("%q: adapter built (err %v)", extra, err)
		}
	}
}
