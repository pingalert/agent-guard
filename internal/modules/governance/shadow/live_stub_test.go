package shadow

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

const stubToken = "shadow-feed-credential-0123456789abcdef"

// startStub serves the three recorded feeds over authenticated HTTPS with a certificate
// generated for this test run (no key material is committed).
func startStub(t *testing.T, pki *StubPKI) *LiveStub {
	t.Helper()
	feeds := map[string][]byte{}
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		feeds[fx.Connector.Kind] = fx.Feed
	}
	stub, err := StartLiveStub(LiveStubConfig{PKI: pki, Token: []byte(stubToken), Feeds: feeds})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stub.Close() })
	return stub
}

func mustPKI(t *testing.T, hosts ...string) *StubPKI {
	t.Helper()
	pki, err := NewStubPKI(hosts...)
	if err != nil {
		t.Fatal(err)
	}
	return pki
}

func liveConnector(t *testing.T, stub *LiveStub, kind string, cfg HTTPSConfig) *HTTPSConnector {
	t.Helper()
	var desc ShadowConnectorV1
	for _, name := range feedFixtures {
		if fx := loadFeed(t, name); fx.Connector.Kind == kind {
			desc = fx.Connector
		}
	}
	desc.Endpoint = stub.URL(kind)
	if cfg.AllowedHosts == nil {
		cfg.AllowedHosts = []string{"127.0.0.1"}
	}
	c, err := NewHTTPSConnector(desc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tokenProvider(authRef, token string) secrets.SecretProvider {
	return secrets.NewLocalStub(map[string][]byte{authRef: []byte(token)})
}

// TestLiveStubTLSAuth: the live stub is a real TLS 1.3 HTTPS server with a certificate
// generated at test time and bearer authentication; the connector pulls every feed over it
// with GET only, and the stub records zero execute calls.
func TestLiveStubTLSAuth(t *testing.T) {
	pki := mustPKI(t, "127.0.0.1")
	stub := startStub(t, pki)
	if !strings.HasPrefix(stub.URL("cloud_agent"), "https://127.0.0.1:") {
		t.Fatalf("stub url %s is not https", stub.URL("cloud_agent"))
	}
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		c := liveConnector(t, stub, fx.Connector.Kind, HTTPSConfig{Secrets: tokenProvider(fx.Connector.AuthRef, stubToken), RootCAs: pki.CertPool})
		feed, err := c.Pull(context.Background())
		if err != nil {
			t.Fatalf("%s pull: %v", name, err)
		}
		if feed.Transport != TransportHTTPS || feed.TLSVersion != "TLS1.3" || feed.PeerSHA256 != pki.FingerprintSHA256 {
			t.Fatalf("%s feed transport = %+v, want TLS1.3 peer %s", name, feed, pki.FingerprintSHA256)
		}
		norm, err := c.Normalize(feed)
		if err != nil || len(norm.Observations) != len(fx.Expect.Discovered) {
			t.Fatalf("%s normalize over https: %+v %v", name, norm, err)
		}
	}
	// Raw probes against the stub: no credential, wrong scheme, wrong token -> 401;
	// plain HTTP to the TLS port never gets an answer.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.CertPool, MinVersion: tls.VersionTLS13}}, Timeout: 5 * time.Second}
	for label, header := range map[string]string{"none": "", "basic": "Basic " + stubToken, "wrong": "Bearer wrong-token-value", "prefix": "Bearer " + stubToken[:10]} {
		req, _ := http.NewRequest(http.MethodGet, stub.URL("cloud_agent"), nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s probe: %v", label, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || strings.Contains(string(body), "invoice-triage") {
			t.Fatalf("%s probe = %d %s, want 401 without inventory", label, resp.StatusCode, body)
		}
	}
	plain := &http.Client{Timeout: 3 * time.Second}
	if resp, err := plain.Get(strings.Replace(stub.URL("cloud_agent"), "https://", "http://", 1)); err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK || strings.Contains(string(body), "invoice-triage") {
			t.Fatalf("plain HTTP served inventory: %d", resp.StatusCode)
		}
	}
	// TLS below 1.3 is refused by the stub.
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.CertPool, MaxVersion: tls.VersionTLS12}}, Timeout: 3 * time.Second}
	if _, err := old.Get(stub.URL("cloud_agent")); err == nil {
		t.Fatal("stub accepted TLS 1.2")
	}
	// An execute attempt against the stub is recorded (so zero is meaningful), and the
	// connector itself never produces one.
	before := stub.Stats()
	if before.ExecuteCalls != 0 || before.NonGET != 0 || before.InventoryGets != 3 || before.Unauthorized != 4 {
		t.Fatalf("stub stats after connector pulls = %+v", before)
	}
	req, _ := http.NewRequest(http.MethodPost, strings.Replace(stub.URL("cloud_agent"), "/v1/inventory/cloud_agent", "/v1/tools/execute", 1), strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+stubToken)
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("stub accepted an execute call")
		}
	}
	if after := stub.Stats(); after.ExecuteCalls != 1 || after.NonGET != 1 {
		t.Fatalf("stub did not record the probe execute call: %+v", after)
	}
}

// TestAuthenticationRequired: every unauthenticated or badly authenticated pull fails
// closed with ErrAuthenticationRequired, creates nothing, and a missing credential never
// reaches the network.
func TestAuthenticationRequired(t *testing.T) {
	pki := mustPKI(t, "127.0.0.1")
	stub := startStub(t, pki)
	fx := loadFeed(t, "cloud-agent-feed.json")
	ref := fx.Connector.AuthRef
	otherPKI := mustPKI(t, "127.0.0.1")
	wrongHost := mustPKI(t, "localhost")
	expired, err := NewStubPKIValidity(time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	wrongHostStub := startStub(t, wrongHost)
	expiredStub := startStub(t, expired)
	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(fx.Feed) }))
	defer plainServer.Close()
	selfSigned := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(fx.Feed) }))
	defer selfSigned.Close()

	cases := map[string]struct {
		stub     *LiveStub
		endpoint string
		cfg      HTTPSConfig
		network  bool
	}{
		"missing credential":    {stub: stub, cfg: HTTPSConfig{Secrets: secrets.NewLocalStub(nil), RootCAs: pki.CertPool}},
		"nil secret provider":   {stub: stub, cfg: HTTPSConfig{Secrets: (*secrets.LocalStub)(nil), RootCAs: pki.CertPool}},
		"credential with CRLF":  {stub: stub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken+"\r\nX-Injected: 1"), RootCAs: pki.CertPool}},
		"short credential":      {stub: stub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, "abc"), RootCAs: pki.CertPool}},
		"wrong token":           {stub: stub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, "wrong-token-0123456789abcdef"), RootCAs: pki.CertPool}, network: true},
		"untrusted certificate": {stub: stub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: otherPKI.CertPool}, network: true},
		"system roots only":     {stub: stub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken)}, network: true},
		"hostname mismatch":     {stub: wrongHostStub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: wrongHost.CertPool}, network: true},
		"expired certificate":   {stub: expiredStub, cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: expired.CertPool}, network: true},
		"plain http server":     {endpoint: strings.Replace(plainServer.URL, "http://", "https://", 1) + "/v1/inventory/cloud_agent", cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: pki.CertPool}},
		"self-signed server":    {endpoint: selfSigned.URL + "/v1/inventory/cloud_agent", cfg: HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: pki.CertPool}},
	}
	for label, tc := range cases {
		desc := fx.Connector
		if tc.stub != nil {
			desc.Endpoint = tc.stub.URL("cloud_agent")
		} else {
			desc.Endpoint = tc.endpoint
		}
		tc.cfg.AllowedHosts = []string{"127.0.0.1"}
		c, err := NewHTTPSConnector(desc, tc.cfg)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		var before StubStats
		if tc.stub != nil {
			before = tc.stub.Stats()
		}
		feed, err := c.Pull(context.Background())
		if !errors.Is(err, ErrAuthenticationRequired) || len(feed.Raw) != 0 {
			t.Fatalf("%s: feed=%d bytes err=%v, want ErrAuthenticationRequired", label, len(feed.Raw), err)
		}
		if status, code := StatusOf(err); status != 412 || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
			t.Fatalf("%s: status %d %s", label, status, code)
		}
		if tc.stub != nil {
			after := tc.stub.Stats()
			if !tc.network && after.Requests != before.Requests {
				t.Fatalf("%s: a missing credential reached the network", label)
			}
			if after.InventoryGets != before.InventoryGets || after.ExecuteCalls != 0 {
				t.Fatalf("%s: inventory served or execute recorded: %+v", label, after)
			}
		}
	}
	// A host outside the operator allowlist is refused before any request (SSRF).
	desc := fx.Connector
	desc.Endpoint = stub.URL("cloud_agent")
	if _, err := NewHTTPSConnector(desc, HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: pki.CertPool, AllowedHosts: []string{"inventory.example.invalid"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-allowlisted host err = %v", err)
	}
	// Redirects are never followed (the bearer credential never leaves the allowlisted host).
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, stub.URL("cloud_agent"), http.StatusFound)
	}))
	defer redirect.Close()
	redirectPool := redirect.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	desc.Endpoint = redirect.URL + "/v1/inventory/cloud_agent"
	c, err := NewHTTPSConnector(desc, HTTPSConfig{Secrets: tokenProvider(ref, stubToken), RootCAs: redirectPool, AllowedHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	before := stub.Stats()
	if _, err = c.Pull(context.Background()); !errors.Is(err, ErrInvalidFeed) {
		t.Fatalf("redirect err = %v, want ErrInvalidFeed (not followed)", err)
	}
	if stub.Stats().Requests != before.Requests {
		t.Fatal("redirect was followed")
	}
	// Through the service: the sync fails closed with 412 and writes nothing.
	bad := liveConnector(t, stub, "cloud_agent", HTTPSConfig{Secrets: tokenProvider(ref, "wrong-token-0123456789abcdef"), RootCAs: pki.CertPool})
	h := newHarness(t, bad)
	wantError(t, h.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", unitTenant, "auth-1", ""), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "connector authentication required")
	if h.registry.creates != 0 || h.store.begins != 0 || len(h.store.events) != 0 {
		t.Fatalf("auth failure wrote: creates=%d begins=%d events=%d", h.registry.creates, h.store.begins, len(h.store.events))
	}
	if s := stub.Stats(); s.ExecuteCalls != 0 || s.NonGET != 0 {
		t.Fatalf("stub recorded execute calls: %+v", s)
	}
}
