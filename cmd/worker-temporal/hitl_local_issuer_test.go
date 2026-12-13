package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// the worker's local resume credential. Keys are generated at run time.

const (
	localTD     = "platform.local"
	localIssuer = "https://local-issuer.platform.local"
	localAgent  = "01999999-0000-7000-8000-0000000000e7"
)

// issuerKeyPEM is a fresh P-256 key as SEC1 PEM, preceded by prefix (the sentinel).
func issuerKeyPEM(t *testing.T, prefix string) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, prefix + "\n" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE " + "KEY", Bytes: der}))
}

// localIssuerEnv is a complete HITL-only environment with the local resume credential.
func localIssuerEnv(t *testing.T, sentinel string) (map[string]string, *ecdsa.PrivateKey) {
	t.Helper()
	env := govEnv(t, sentinel)
	env["TEMPORAL_WORKFLOWS"] = hitlwf.WorkflowName
	dropVars(env, sodVariables...)
	key, keyPEM := issuerKeyPEM(t, sentinel)
	env[envHITLLocalIssuerFile] = secretFile(t, "local-issuer.pem", keyPEM)
	env[envHITLLocalTrustDomain] = localTD
	env[envHITLLocalIssuerClaim] = localIssuer
	return env, key
}

// captureLogs replaces the default logger for the test and returns what it wrote.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lockedWriter{&mu, &buf}, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// TestHITLLocalIssuerOnlyInLocal: the key file, and either companion on its own, is a start
// error in every environment but local, naming the setting and the local-only rule, whatever
// else is configured, and the same environment starts without them. TEMPORAL_ENVIRONMENT
// unset or empty is no environment at all: the worker does not start there with or without
// the settings, and the plugin configuration answers the local-only refusal first for it
// too. In local it is accepted.
func TestHITLLocalIssuerOnlyInLocal(t *testing.T) {
	for _, environment := range []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"} {
		t.Run(environment, func(t *testing.T) {
			sentinel := govSentinel(t)
			baseEnv(t, environment)
			env, _ := localIssuerEnv(t, sentinel)
			env["WORKER_HITL_TOOLGW_URL"] = "https://tool-gw.platform.svc:8443/v1/tool-gateway/invoke"
			for _, name := range hitlLocalIssuerVariables {
				t.Setenv(name, "")
			}
			control := map[string]string{}
			for k, v := range env {
				control[k] = v
			}
			dropVars(control, hitlLocalIssuerVariables...)
			setEnv(t, control)
			if _, err := loadGov(t); err != nil {
				t.Fatalf("control: %s does not start without the local issuer settings: %v", environment, err)
			}
			for _, only := range [][]string{hitlLocalIssuerVariables, {envHITLLocalIssuerFile}, {envHITLLocalTrustDomain}, {envHITLLocalIssuerClaim}} {
				setEnv(t, control)
				for _, name := range only {
					t.Setenv(name, env[name])
				}
				_, err := loadGov(t)
				if err == nil || !strings.Contains(err.Error(), "local-only") || !strings.Contains(err.Error(), only[0]) || !strings.Contains(err.Error(), "TEMPORAL_ENVIRONMENT") {
					t.Fatalf("%s with %v: err = %v", environment, only, err)
				}
				if strings.Contains(err.Error(), sentinel) {
					t.Fatalf("the start error carries file bytes: %v", err)
				}
			}
			// Still the local-only refusal when everything else is broken too, and when no
			// workflow is requested at all (where it would otherwise be silently ignored).
			for name, broken := range map[string]map[string]string{
				"no_token_key_other_workflow": {"WORKER_HITL_TOKEN_KEY_FILE": "", "TEMPORAL_WORKFLOWS": sodwf.WorkflowName},
				"no_database":                 {"WORKER_DATABASE_URL_FILE": ""},
				"no_object_store":             {"WORKER_S3_ENDPOINT": ""},
				"nothing_requested":           {"TEMPORAL_WORKFLOWS": ""},
			} {
				setEnv(t, env)
				setEnv(t, broken)
				if _, err := loadGov(t); err == nil || !strings.Contains(err.Error(), "local-only") {
					t.Fatalf("%s (%s): the local-only refusal is not first: %v", environment, name, err)
				}
			}
		})
	}
	// TEMPORAL_ENVIRONMENT unset, and set to the empty string (review F6).
	for name, unset := range map[string]bool{"unset": true, "empty": false} {
		t.Run(name, func(t *testing.T) {
			sentinel := govSentinel(t)
			baseEnv(t, "")
			env, _ := localIssuerEnv(t, sentinel)
			env["WORKER_HITL_TOOLGW_URL"] = "https://tool-gw.platform.svc:8443/v1/tool-gateway/invoke"
			control := map[string]string{}
			for k, v := range env {
				control[k] = v
			}
			dropVars(control, hitlLocalIssuerVariables...)
			apply := func(vars map[string]string, only []string) {
				setEnv(t, vars)
				for _, n := range only {
					t.Setenv(n, env[n])
				}
				if unset {
					// t.Setenv (baseEnv) restores the variable when the test ends.
					if err := os.Unsetenv("TEMPORAL_ENVIRONMENT"); err != nil {
						t.Fatal(err)
					}
				}
				if value, present := os.LookupEnv("TEMPORAL_ENVIRONMENT"); value != "" || present == unset {
					t.Fatalf("TEMPORAL_ENVIRONMENT = %q (present %v)", value, present)
				}
			}
			for _, only := range [][]string{nil, hitlLocalIssuerVariables, {envHITLLocalIssuerFile}, {envHITLLocalTrustDomain}, {envHITLLocalIssuerClaim}} {
				// The full load: no environment, no worker, whatever the settings are; the key
				// file is never accepted.
				apply(control, only)
				c, err := loadGov(t)
				if err == nil || !errors.Is(err, exectemporal.ErrNamespaceMissing) || c.plugins.governance.localIssuer.enabled() {
					t.Fatalf("with %v: the worker loaded its configuration without an environment: %+v %v", only, c.plugins.governance.localIssuer, err)
				}
				if strings.Contains(err.Error(), sentinel) {
					t.Fatalf("the start error carries file bytes: %v", err)
				}
				if _, _, err = startWorker(t); err == nil {
					t.Fatalf("with %v: the worker started without an environment", only)
				}
				// The plugin configuration on a config loadConfig would not produce for this
				// environment: the local-only refusal, naming the setting, before anything else.
				forged := config{environment: os.Getenv("TEMPORAL_ENVIRONMENT"), workflows: []string{hitlwf.WorkflowName}}
				_, err = loadPluginConfig(forged)
				if len(only) == 0 {
					if err != nil && strings.Contains(err.Error(), "local-only") {
						t.Fatalf("control: a local-only refusal without the settings: %v", err)
					}
					continue
				}
				if err == nil || !strings.Contains(err.Error(), "local-only") || !strings.Contains(err.Error(), only[0]) || !strings.Contains(err.Error(), "TEMPORAL_ENVIRONMENT") {
					t.Fatalf("with %v: err = %v", only, err)
				}
				if strings.Contains(err.Error(), sentinel) {
					t.Fatalf("the refusal carries file bytes: %v", err)
				}
			}
			// The local-only refusal stays first when everything else is broken too, and when
			// no workflow is requested.
			for broken, vars := range map[string]map[string]string{
				"no_token_key_other_workflow": {"WORKER_HITL_TOKEN_KEY_FILE": "", "TEMPORAL_WORKFLOWS": sodwf.WorkflowName},
				"no_database":                 {"WORKER_DATABASE_URL_FILE": ""},
				"no_object_store":             {"WORKER_S3_ENDPOINT": ""},
				"nothing_requested":           {"TEMPORAL_WORKFLOWS": ""},
			} {
				apply(env, nil)
				setEnv(t, vars)
				forged := config{environment: os.Getenv("TEMPORAL_ENVIRONMENT")}
				if raw := os.Getenv("TEMPORAL_WORKFLOWS"); raw != "" {
					forged.workflows = strings.Split(raw, ",")
				}
				if _, err := loadPluginConfig(forged); err == nil || !strings.Contains(err.Error(), "local-only") {
					t.Fatalf("%s: the local-only refusal is not first: %v", broken, err)
				}
				if _, err := loadGov(t); err == nil {
					t.Fatalf("%s: the worker loaded its configuration without an environment", broken)
				}
			}
		})
	}
	// The gateway client refuses on its own a configuration loadConfig would not produce.
	sentinel := govSentinel(t)
	baseEnv(t, "local")
	env, _ := localIssuerEnv(t, sentinel)
	setEnv(t, env)
	c, err := loadGov(t)
	if err != nil || !c.plugins.governance.localIssuer.enabled() || c.plugins.governance.localIssuer.trustDomain.Name() != localTD ||
		c.plugins.governance.localIssuer.issuer != localIssuer {
		t.Fatalf("local: %+v %v", c.plugins.governance.localIssuer, err)
	}
	for _, environment := range []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap", "", "Local"} {
		forged := c
		forged.environment = environment
		gw, err := hitlResumeGateway(forged, c.plugins.governance)
		if gw != nil || err == nil || !strings.Contains(err.Error(), "local-only") {
			t.Fatalf("environment %q: a credentialed gateway client was built (%v)", environment, err)
		}
		if _, err := loadHITLLocalIssuer(forged); err == nil {
			t.Fatalf("environment %q: the loader accepted the key", environment)
		}
		td := spiffeid.RequireTrustDomainFromString(localTD)
		key, _ := issuerKeyPEM(t, "")
		if authorize, err := hitl.LocalResumeAuthorizer(environment, td, localIssuer, key, nil); authorize != nil || !errors.Is(err, wim.ErrLocalIssuerNotLocal) {
			t.Fatalf("environment %q: the mint was built", environment)
		}
	}
	// And the whole start path composes in local.
	if _, deps, err := startWorker(t); err != nil || deps.hitlActs == nil {
		t.Fatalf("local start: %v", err)
	}
}

// TestHITLLocalIssuerConfigRefused: every incomplete, malformed or stray setting in local is
// a start error naming its variable, never carrying key bytes.
func TestHITLLocalIssuerConfigRefused(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalECPrivateKey(p384)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	for name, tc := range map[string]struct {
		want string
		edit func(t *testing.T, sentinel string, e map[string]string, key *ecdsa.PrivateKey)
	}{
		"no_trust_domain": {envHITLLocalTrustDomain, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalTrustDomain] = ""
		}},
		"invalid_trust_domain": {envHITLLocalTrustDomain, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalTrustDomain] = "Not A Domain"
		}},
		"no_issuer": {envHITLLocalIssuerClaim, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerClaim] = ""
		}},
		"fake_issuer": {envHITLLocalIssuerClaim, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerClaim] = wim.FakeIssuerURI
		}},
		"key_unreadable": {envHITLLocalIssuerFile, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile] = "/nonexistent/key.pem"
		}},
		"key_is_a_directory": {envHITLLocalIssuerFile, func(t *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile] = t.TempDir()
		}},
		"key_empty": {envHITLLocalIssuerFile, func(t *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile] = secretFile(t, "k", "  \n")
		}},
		"key_garbage": {envHITLLocalIssuerFile, func(t *testing.T, s string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile] = secretFile(t, "k", s+" not a key")
		}},
		"key_is_public": {envHITLLocalIssuerFile, func(t *testing.T, _ string, e map[string]string, key *ecdsa.PrivateKey) {
			der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
			e[envHITLLocalIssuerFile] = secretFile(t, "k", block("PUBLIC KEY", der))
		}},
		"key_p384": {envHITLLocalIssuerFile, func(t *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile] = secretFile(t, "k", block("EC PRIVATE "+"KEY", p384DER))
		}},
		"key_rsa": {envHITLLocalIssuerFile, func(t *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile] = secretFile(t, "k", block("PRIVATE "+"KEY", rsaDER))
		}},
		"key_two_blocks": {envHITLLocalIssuerFile, func(t *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			_, one := issuerKeyPEM(t, "")
			_, two := issuerKeyPEM(t, "")
			e[envHITLLocalIssuerFile] = secretFile(t, "k", one+two)
		}},
		"trust_domain_without_key": {envHITLLocalIssuerFile, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile], e[envHITLLocalIssuerClaim] = "", ""
		}},
		"issuer_without_key": {envHITLLocalIssuerFile, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e[envHITLLocalIssuerFile], e[envHITLLocalTrustDomain] = "", ""
		}},
		"hitl_workflow_not_requested": {hitlwf.WorkflowName, func(_ *testing.T, _ string, e map[string]string, _ *ecdsa.PrivateKey) {
			e["TEMPORAL_WORKFLOWS"] = ""
			dropVars(e, hitlVariables...)
			dropVars(e, valkeyVariables...)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			sentinel := govSentinel(t)
			baseEnv(t, "local")
			env, key := localIssuerEnv(t, sentinel)
			tc.edit(t, sentinel, env, key)
			setEnv(t, env)
			_, err := loadGov(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one naming %s", err, tc.want)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), "BEGIN") {
				t.Fatalf("the start error carries file bytes: %v", err)
			}
		})
	}
}

// resumeServer records what a resumed call carried.
type resumeServer struct {
	*httptest.Server
	mu      sync.Mutex
	headers []http.Header
}

func newResumeServer(t *testing.T, status int, location string) *resumeServer {
	t.Helper()
	s := &resumeServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.headers = append(s.headers, r.Header.Clone())
		s.mu.Unlock()
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *resumeServer) seen() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers...)
}

// TestHITLResumeGateway: with the key (local only) a resumed call carries the bearer of
// exactly the call's subject next to the capability token, and no redirect is followed;
// without the key the call is what it always was: no Authorization in local and ci, and no
// request at all anywhere else. Nothing logged holds the key or a token.
func TestHITLResumeGateway(t *testing.T) {
	logs := captureLogs(t)
	sentinel := govSentinel(t)
	baseEnv(t, "local")
	env, key := localIssuerEnv(t, sentinel)
	elsewhere := newResumeServer(t, http.StatusOK, "")
	gateway := newResumeServer(t, http.StatusOK, "")
	env["WORKER_HITL_TOOLGW_URL"] = gateway.URL + "/v1/tool-gateway/invoke"
	setEnv(t, env)
	c, err := loadGov(t)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := hitlResumeGateway(c, c.plugins.governance)
	if err != nil {
		t.Fatal(err)
	}
	subject := hitl.ResumeSubject{TenantID: testTenant, PrincipalID: localAgent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		RequesterPrincipalID: localAgent, RequesterPrincipalType: "agent"}
	response, err := gw.Resume(context.Background(), hitl.ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "hitl1.cap.token"})
	if err != nil || response.Status != http.StatusOK {
		t.Fatalf("resume: %+v %v", response, err)
	}
	seen := gateway.seen()
	if len(seen) != 1 || seen[0].Get(hitl.TokenHeader) != "hitl1.cap.token" || len(seen[0].Values("Authorization")) != 1 {
		t.Fatalf("resumed call headers: %v", len(seen))
	}
	bearer := strings.TrimPrefix(seen[0].Get("Authorization"), "Bearer ")
	td := spiffeid.RequireTrustDomainFromString(localTD)
	bundles, err := wim.LocalIssuerBundles("local", td, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := wim.NewVerifier(wim.Policy{Environment: "local", TrustDomain: td, Audience: "tool-gw", Issuer: localIssuer,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}, bundles)
	if err != nil {
		t.Fatal(err)
	}
	id, err := verifier.VerifyJWT(bearer)
	if err != nil || id.Workload != (wim.WorkloadID{TenantID: testTenant, AgentID: localAgent}) || id.ExpiresAt.Sub(id.IssuedAt).Seconds() > 60 {
		t.Fatalf("minted identity = %+v (%v)", id, err)
	}
	// No credential unless the stored envelope is AGENT-typed and its principal is the
	// approval's recorded requester: a person's approval (USER-typed), an AGENT-typed
	// envelope whose principal is not the requester, and a requester not recorded as an agent, are sent as before, without a bearer.
	for i, s := range []hitl.ResumeSubject{
		{TenantID: testTenant, PrincipalID: localAgent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, RequesterPrincipalID: localAgent},
		{TenantID: testTenant, PrincipalID: localAgent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RequesterPrincipalID: testTenant},
		{TenantID: testTenant, PrincipalID: localAgent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
		// a row filed before governance 0029 (no recorded requester type) or by a user.
		{TenantID: testTenant, PrincipalID: localAgent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RequesterPrincipalID: localAgent},
		{TenantID: testTenant, PrincipalID: localAgent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RequesterPrincipalID: localAgent, RequesterPrincipalType: "user"},
	} {
		if _, err = gw.Resume(context.Background(), hitl.ResumeCall{Subject: s, Invocation: []byte(`{}`), Token: "t"}); err != nil {
			t.Fatal(err)
		}
		if seen = gateway.seen(); len(seen) != 2+i || len(seen[1+i].Values("Authorization")) != 0 || seen[1+i].Get(hitl.TokenHeader) != "t" {
			t.Fatalf("subject %d: a credential was sent for a subject that is not the requesting agent", i)
		}
	}
	// A redirect is answered as it is: the credential never follows it.
	redirecting := newResumeServer(t, http.StatusTemporaryRedirect, elsewhere.URL+"/v1/tool-gateway/invoke")
	forRedirect := c.plugins.governance
	forRedirect.toolGatewayURL = redirecting.URL + "/v1/tool-gateway/invoke"
	rgw, err := hitlResumeGateway(c, forRedirect)
	if err != nil {
		t.Fatal(err)
	}
	response, err = rgw.Resume(context.Background(), hitl.ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "t"})
	if err != nil || response.Status != http.StatusTemporaryRedirect || len(elsewhere.seen()) != 0 || len(redirecting.seen()) != 1 {
		t.Fatalf("redirect: %+v %v, followed %d", response, err, len(elsewhere.seen()))
	}

	// Without the key: exactly the client of before.
	plain := c.plugins.governance
	plain.localIssuer = hitlLocalIssuerConfig{}
	for _, environment := range []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"} {
		before := len(gateway.seen())
		forged := c
		forged.environment = environment
		pgw, err := hitlResumeGateway(forged, plain)
		if err != nil {
			t.Fatal(err)
		}
		response, err = pgw.Resume(context.Background(), hitl.ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "hitl1.cap.token"})
		after := gateway.seen()
		if localOrCI(environment) {
			if err != nil || response.Status != http.StatusOK || len(after) != before+1 || len(after[before].Values("Authorization")) != 0 ||
				after[before].Get(hitl.TokenHeader) != "hitl1.cap.token" {
				t.Fatalf("%s without the key: %+v %v", environment, response, err)
			}
			continue
		}
		if !errors.Is(err, errNoToolGatewayIdentity) || len(after) != before {
			t.Fatalf("%s without the key: err %v, requests %d", environment, err, len(after)-before)
		}
	}

	out := logs.String()
	if !strings.Contains(out, hitlLocalIssuerEnabledAt) {
		t.Fatalf("enabling the local issuer was not logged: %q", out)
	}
	der, _ := x509.MarshalECPrivateKey(key)
	body := string(pem.EncodeToMemory(&pem.Block{Type: "X", Bytes: der}))
	if strings.Contains(out, bearer) || strings.Contains(out, "eyJ") || strings.Contains(out, sentinel) || strings.Contains(out, strings.Split(body, "\n")[1]) ||
		strings.Contains(out, env[envHITLLocalIssuerFile]) {
		t.Fatalf("the log holds a token, key material or the key path: %q", out)
	}
}

// TestHITLLocalIssuerKeyModeWarning: a key file open to group or others is reported once per
// read with the setting's name and the mode, never the path or the key; 0600 is silent.
func TestHITLLocalIssuerKeyModeWarning(t *testing.T) {
	for mode, warned := range map[os.FileMode]bool{0o600: false, 0o400: false, 0o644: true, 0o640: true, 0o604: true} {
		logs := captureLogs(t)
		_, keyPEM := issuerKeyPEM(t, "")
		path := secretFile(t, "k.pem", keyPEM)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Setenv(envHITLLocalIssuerFile, path)
		if _, err := hitlLocalIssuerKey(); err != nil {
			t.Fatal(err)
		}
		out := logs.String()
		if got := strings.Contains(out, "worker.hitl_local_issuer_key_mode"); got != warned {
			t.Fatalf("mode %04o: warned = %v, want %v (%q)", mode, got, warned, out)
		}
		if strings.Contains(out, path) || strings.Contains(out, "BEGIN") {
			t.Fatalf("mode %04o: the warning carries the path or the key: %q", mode, out)
		}
	}
}

// TestHITLLocalIssuerCredentialAllowlist: hitl_local_issuer.go names exactly one file
// variable (the key file; there is no literal form of it), and the three settings are the
// whole surface.
func TestHITLLocalIssuerCredentialAllowlist(t *testing.T) {
	if !reflect.DeepEqual(hitlLocalIssuerVariables, []string{"WORKER_HITL_LOCAL_ISSUER_KEY_FILE", "WORKER_HITL_SPIFFE_TRUST_DOMAIN", "WORKER_HITL_SPIFFE_JWT_ISSUER"}) {
		t.Fatalf("settings = %v", hitlLocalIssuerVariables)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "hitl_local_issuer.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	shape := regexp.MustCompile(`^WORKER_[A-Z0-9_]*$`)
	seen := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if v, err := strconv.Unquote(lit.Value); err == nil && shape.MatchString(v) {
				seen[v] = true
			}
		}
		return true
	})
	var got []string
	for name := range seen {
		got = append(got, name)
	}
	sort.Strings(got)
	want := append([]string{}, hitlLocalIssuerVariables...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hitl_local_issuer.go reads %v, want exactly %v", got, want)
	}
}
