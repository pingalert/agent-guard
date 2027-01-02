package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// checkIdP serves /.well-known/openid-configuration with answer(issuer) and counts the requests it got.
type checkIdP struct {
	srv  *httptest.Server
	hits atomic.Int64
}

func newCheckIdP(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, issuer string)) *checkIdP {
	t.Helper()
	idp := &checkIdP{}
	idp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.hits.Add(1)
		answer(w, r, idp.srv.URL)
	}))
	t.Cleanup(idp.srv.Close)
	return idp
}

func checkDocument(issuer string) map[string]string {
	return map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
		"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks"}
}

func serveCheckJSON(w http.ResponseWriter, doc any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// runDiscoveryCheck runs the check with CONTROL_API_OIDC_ISSUER = issuer and returns the exit code and the output.
func runDiscoveryCheck(t *testing.T, issuer string, timeout time.Duration) (int, string) {
	t.Helper()
	var out bytes.Buffer
	env := map[string]string{"CONTROL_API_OIDC_ISSUER": issuer}
	done := make(chan int, 1)
	go func() {
		done <- checkOIDCDiscovery(context.Background(), func(k string) string { return env[k] }, nil, timeout, &out)
	}()
	select {
	case code := <-done:
		return code, out.String()
	case <-time.After(timeout + 5*time.Second):
		t.Fatalf("discovery check not bounded by its %v timeout", timeout)
		return 0, ""
	}
}

func assertOneLine(t *testing.T, out, want string) {
	t.Helper()
	if out != want+"\n" {
		t.Fatalf("discovery check printed %q, want exactly the line %q", out, want)
	}
}

// TestDiscoveryCheckOK: a valid document, with or without a trailing slash on the issuer, exits 0 with the
// ok line.
func TestDiscoveryCheckOK(t *testing.T) {
	idp := newCheckIdP(t, func(w http.ResponseWriter, r *http.Request, issuer string) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		serveCheckJSON(w, checkDocument(issuer))
	})
	for _, issuer := range []string{idp.srv.URL, idp.srv.URL + "/"} {
		code, out := runDiscoveryCheck(t, issuer, 2*time.Second)
		if code != 0 {
			t.Fatalf("valid discovery exit %d: %s", code, out)
		}
		assertOneLine(t, out, discoveryCheckOK)
	}
}

// TestDiscoveryCheckUnreachable: nothing listening, an IdP that never answers (bounded by the timeout) and a
// redirect off the issuer's origin all exit 1 with an unreachable line.
func TestDiscoveryCheckUnreachable(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	code, out := runDiscoveryCheck(t, closedURL, 2*time.Second)
	if code != 1 {
		t.Fatalf("closed issuer exit %d", code)
	}
	assertOneLine(t, out, discoveryCheckUnreachable)

	release := make(chan struct{})
	stall := newCheckIdP(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	start := time.Now()
	code, out = runDiscoveryCheck(t, stall.srv.URL, 200*time.Millisecond)
	if code != 1 || time.Since(start) > 3*time.Second {
		t.Fatalf("stalled issuer exit %d after %v", code, time.Since(start))
	}
	assertOneLine(t, out, discoveryCheckTimedOut)

	other := newCheckIdP(t, func(w http.ResponseWriter, _ *http.Request, issuer string) { serveCheckJSON(w, checkDocument(issuer)) })
	redirect := newCheckIdP(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		http.Redirect(w, r, other.srv.URL+"/.well-known/openid-configuration", http.StatusFound)
	})
	code, out = runDiscoveryCheck(t, redirect.srv.URL, 2*time.Second)
	if code != 1 || other.hits.Load() != 0 {
		t.Fatalf("off-origin redirect exit %d, followed %d times", code, other.hits.Load())
	}
	assertOneLine(t, out, discoveryCheckUnreachable)
}

// TestDiscoveryCheckMalformed: an error status, a body that is not JSON, a document without jwks_uri or
// with an endpoint off the issuer's origin, and a document over 1 MiB exit 1 with the malformed line; a document
// naming another issuer exits 1 with the issuer line.
func TestDiscoveryCheckMalformed(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request, string){
		"status_404": func(w http.ResponseWriter, r *http.Request, _ string) { http.NotFound(w, r) },
		"not_json":   func(w http.ResponseWriter, _ *http.Request, _ string) { _, _ = w.Write([]byte("<html>sign in</html>")) },
		"no_jwks_uri": func(w http.ResponseWriter, _ *http.Request, issuer string) {
			doc := checkDocument(issuer)
			delete(doc, "jwks_uri")
			serveCheckJSON(w, doc)
		},
		"token_endpoint_off_origin": func(w http.ResponseWriter, _ *http.Request, issuer string) {
			doc := checkDocument(issuer)
			doc["token_endpoint"] = "https://elsewhere.example.invalid/token"
			serveCheckJSON(w, doc)
		},
		"over_1_MiB": func(w http.ResponseWriter, _ *http.Request, issuer string) {
			doc := checkDocument(issuer)
			doc["padding"] = strings.Repeat("a", 1<<20)
			serveCheckJSON(w, doc)
		},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newCheckIdP(t, answer)
			code, out := runDiscoveryCheck(t, idp.srv.URL, 2*time.Second)
			if code != 1 {
				t.Fatalf("%s exit %d: %s", name, code, out)
			}
			assertOneLine(t, out, discoveryCheckMalformed)
		})
	}
	t.Run("issuer_mismatch", func(t *testing.T) {
		idp := newCheckIdP(t, func(w http.ResponseWriter, _ *http.Request, issuer string) {
			doc := checkDocument(issuer)
			doc["issuer"] = issuer + "/realms/other"
			serveCheckJSON(w, doc)
		})
		code, out := runDiscoveryCheck(t, idp.srv.URL, 2*time.Second)
		if code != 1 {
			t.Fatalf("issuer mismatch exit %d: %s", code, out)
		}
		assertOneLine(t, out, discoveryCheckIssuer)
	})
}

// TestDiscoveryCheckNeverPrintsBody: whatever the IdP answers, the one line holds neither the response
// body, the IdP's text nor the issuer URL.
func TestDiscoveryCheckNeverPrintsBody(t *testing.T) {
	const idpText = "placeholder-idp-error-text"
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request, string){
		"error_status_with_text": func(w http.ResponseWriter, _ *http.Request, _ string) {
			http.Error(w, idpText, http.StatusInternalServerError)
		},
		"text_body": func(w http.ResponseWriter, _ *http.Request, _ string) { _, _ = w.Write([]byte(idpText)) },
		"issuer_is_text": func(w http.ResponseWriter, _ *http.Request, issuer string) {
			doc := checkDocument(issuer)
			doc["issuer"] = idpText
			serveCheckJSON(w, doc)
		},
		"endpoint_is_text": func(w http.ResponseWriter, _ *http.Request, issuer string) {
			doc := checkDocument(issuer)
			doc["jwks_uri"] = "https://" + idpText + ".example.invalid/jwks"
			serveCheckJSON(w, doc)
		},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newCheckIdP(t, answer)
			code, out := runDiscoveryCheck(t, idp.srv.URL, 2*time.Second)
			if code != 1 || strings.Count(out, "\n") != 1 {
				t.Fatalf("%s: exit %d, output %q: want exit 1 and one line", name, code, out)
			}
			for _, leak := range []string{idpText, idp.srv.URL, strings.TrimPrefix(idp.srv.URL, "http://")} {
				if strings.Contains(out, leak) {
					t.Fatalf("%s: discovery check output %q leaks %q", name, out, leak)
				}
			}
		})
	}
}

// TestDiscoveryCheckRefusesBadIssuer: an unset issuer, and one that is not an http(s) URL or carries user
// info, a query or a fragment, exit 1 before any request.
func TestDiscoveryCheckRefusesBadIssuer(t *testing.T) {
	idp := newCheckIdP(t, func(w http.ResponseWriter, _ *http.Request, issuer string) { serveCheckJSON(w, checkDocument(issuer)) })
	host := strings.TrimPrefix(idp.srv.URL, "http://")
	code, out := runDiscoveryCheck(t, "", time.Second)
	if code != 1 {
		t.Fatalf("unset issuer exit %d", code)
	}
	assertOneLine(t, out, discoveryCheckNoIssuer)
	for _, issuer := range []string{host, "ftp://" + host, "http://placeholder-user@" + host, idp.srv.URL + "/?realm=x",
		idp.srv.URL + "/#x", idp.srv.URL + "/?", "http://", "http://" + host + "/ x"} {
		code, out := runDiscoveryCheck(t, issuer, time.Second)
		if code != 1 {
			t.Fatalf("issuer %q exit %d", issuer, code)
		}
		assertOneLine(t, out, discoveryCheckBadIssuer)
	}
	if n := idp.hits.Load(); n != 0 {
		t.Fatalf("a refused issuer reached the IdP %d times", n)
	}
}

// TestDiscoveryCheckMode: exactly --mode=check-oidc-discovery runs the check (10 s timeout,
// the default client, the process environment) instead of the API server; every other argument list does not.
func TestDiscoveryCheckMode(t *testing.T) {
	if discoveryCheckTimeout != 10*time.Second {
		t.Fatalf("discovery check timeout %v, want 10s", discoveryCheckTimeout)
	}
	if processMode([]string{"--mode=check-oidc-discovery"}) != modeCheckOIDCDiscovery {
		t.Fatal("check-oidc-discovery mode not selected")
	}
	idp := newCheckIdP(t, func(w http.ResponseWriter, _ *http.Request, issuer string) { serveCheckJSON(w, checkDocument(issuer)) })
	env := func(k string) string {
		if k == "CONTROL_API_OIDC_ISSUER" {
			return idp.srv.URL
		}
		return ""
	}
	for _, args := range [][]string{nil, {"--mode=context-fw"}, {"--mode=hybrid-worker"}, {"--mode=check-oidc-discovery", "x"},
		{"--mode", "check-oidc-discovery"}} {
		var out bytes.Buffer
		if _, ok := runOneShot(context.Background(), args, env, &out); ok || out.Len() != 0 {
			t.Fatalf("%v ran the discovery check", args)
		}
	}
	var out bytes.Buffer
	code, ok := runOneShot(context.Background(), []string{"--mode=check-oidc-discovery"}, env, &out)
	if !ok || code != 0 || idp.hits.Load() != 1 {
		t.Fatalf("--mode=check-oidc-discovery: ran %v, exit %d, %d requests: %s", ok, code, idp.hits.Load(), out.String())
	}
	assertOneLine(t, out.String(), discoveryCheckOK)
}
