package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const idpErrorText = "placeholder-idp-error-text"

// discoveryServer serves doc (with {{base}} replaced by the server's URL) at the discovery path with status.
func discoveryServer(t *testing.T, status int, doc string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(strings.ReplaceAll(doc, "{{base}}", srv.URL)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

const goodDoc = `{"issuer":"{{base}}/local","authorization_endpoint":"{{base}}/local/authorize","token_endpoint":"{{base}}/local/token","jwks_uri":"{{base}}/local/jwks"}`

// TestCheckDiscovery: the login path's rules, one fixed error per failure, never the body or the IdP's text.
func TestCheckDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ok := discoveryServer(t, http.StatusOK, goodDoc)
	if err := CheckDiscovery(ctx, nil, ok.URL+"/local/"); err != nil {
		t.Fatalf("valid discovery refused: %v", err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	cases := map[string]struct {
		issuer string
		want   error
	}{
		"unreachable":    {closed.URL + "/local", ErrDiscoveryUnreachable},
		"status":         {discoveryServer(t, http.StatusInternalServerError, `{"error":"`+idpErrorText+`"}`).URL + "/local", ErrDiscoveryMalformed},
		"not json":       {discoveryServer(t, http.StatusOK, idpErrorText).URL + "/local", ErrDiscoveryMalformed},
		"no issuer":      {discoveryServer(t, http.StatusOK, `{"authorization_endpoint":"{{base}}/local/authorize","token_endpoint":"{{base}}/local/token","jwks_uri":"{{base}}/local/jwks"}`).URL + "/local", ErrDiscoveryIssuer},
		"issuer differs": {discoveryServer(t, http.StatusOK, strings.Replace(goodDoc, `"issuer":"{{base}}/local"`, `"issuer":"https://`+idpErrorText+`.example"`, 1)).URL + "/local", ErrDiscoveryIssuer},
		"no jwks_uri":    {discoveryServer(t, http.StatusOK, `{"issuer":"{{base}}/local","authorization_endpoint":"{{base}}/local/authorize","token_endpoint":"{{base}}/local/token"}`).URL + "/local", ErrDiscoveryMalformed},
		"off-origin":     {discoveryServer(t, http.StatusOK, strings.Replace(goodDoc, `"jwks_uri":"{{base}}/local/jwks"`, `"jwks_uri":"https://`+idpErrorText+`.example/jwks"`, 1)).URL + "/local", ErrDiscoveryMalformed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := CheckDiscovery(ctx, nil, tc.issuer)
			if !errors.Is(err, tc.want) {
				t.Fatalf("discovery error %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), idpErrorText) || strings.Contains(err.Error(), "127.0.0.1") {
				t.Fatalf("discovery error carries IdP text or the URL: %v", err)
			}
		})
	}
}

// TestCheckDiscoveryLimits: the login path's size and redirect limits, which fetchMetadata now carries: a valid
// document one byte over 1 MiB is malformed (read short), and at most two same-origin redirects are followed.
func TestCheckDiscoveryLimits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	doc := strings.TrimSuffix(goodDoc, "}") + `,"padding":"`
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := strings.ReplaceAll(doc, "{{base}}", srv.URL)
		pad := (1 << 20) + 1 - len(body) - len(`"}`)
		_, _ = w.Write([]byte(body + strings.Repeat("x", pad) + `"}`))
	}))
	t.Cleanup(srv.Close)
	if err := CheckDiscovery(ctx, nil, srv.URL+"/local"); !errors.Is(err, ErrDiscoveryMalformed) {
		t.Fatalf("discovery document over 1 MiB accepted: %v", err)
	}

	hops := func(n int) string {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hop := 0
			if _, err := fmt.Sscanf(r.URL.Query().Get("hop"), "%d", &hop); err != nil {
				hop = 0
			}
			if hop < n {
				http.Redirect(w, r, fmt.Sprintf("/local/.well-known/openid-configuration?hop=%d", hop+1), http.StatusFound)
				return
			}
			_, _ = w.Write([]byte(strings.ReplaceAll(goodDoc, "{{base}}", srv.URL)))
		}))
		t.Cleanup(srv.Close)
		return srv.URL + "/local"
	}
	if err := CheckDiscovery(ctx, nil, hops(2)); err != nil {
		t.Fatalf("two same-origin redirects refused: %v", err)
	}
	if err := CheckDiscovery(ctx, nil, hops(3)); !errors.Is(err, ErrDiscoveryUnreachable) {
		t.Fatalf("third same-origin redirect followed: %v", err)
	}
}

// TestCheckDiscoveryRedirectStaysOnOrigin: a redirect off the issuer's origin is refused (unreachable), as on the
// login path; followed, the other origin's valid document would fail as an issuer mismatch instead.
func TestCheckDiscoveryRedirectStaysOnOrigin(t *testing.T) {
	other := discoveryServer(t, http.StatusOK, goodDoc)
	srv := httptest.NewServer(http.RedirectHandler(other.URL+"/local/.well-known/openid-configuration", http.StatusFound))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := CheckDiscovery(ctx, nil, srv.URL+"/local"); !errors.Is(err, ErrDiscoveryUnreachable) {
		t.Fatalf("off-origin redirect followed: %v", err)
	}
}
