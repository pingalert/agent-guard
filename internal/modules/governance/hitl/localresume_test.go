package hitl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// unit tests of the local resume credential. Keys are generated per test.

const (
	resumeTD     = "platform.local"
	resumeIssuer = "https://local-issuer.platform.local"
)

func resumeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// verifierFor is the verifier a service with audience builds from the public half.
func verifierFor(t *testing.T, key *ecdsa.PrivateKey, audience string, now func() time.Time) *wim.Verifier {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString(resumeTD)
	bundles, err := wim.LocalIssuerBundles("local", td, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wim.NewVerifier(wim.Policy{Environment: "local", TrustDomain: td, Audience: audience, Issuer: resumeIssuer,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew, Now: now}, bundles)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func bearerOf(t *testing.T, req *http.Request) string {
	t.Helper()
	values := req.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		t.Fatalf("Authorization = %d values", len(values))
	}
	return strings.TrimPrefix(values[0], "Bearer ")
}

// TestLocalResumeAuthorizerOnlyInLocal: the authorizer cannot be built in any environment
// but exactly "local", and not with an unusable trust domain, issuer or key.
func TestLocalResumeAuthorizerOnlyInLocal(t *testing.T) {
	key := resumeKey(t)
	td := spiffeid.RequireTrustDomainFromString(resumeTD)
	for _, environment := range []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap", "prod", "", "Local", "LOCAL",
		" local", "local ", "localhost", "dev"} {
		authorize, err := LocalResumeAuthorizer(environment, td, resumeIssuer, key, nil)
		if authorize != nil || !errors.Is(err, wim.ErrLocalIssuerNotLocal) {
			t.Fatalf("environment %q: authorizer built (%v)", environment, err)
		}
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, build := range map[string]func() (func(*http.Request, ResumeSubject) error, error){
		"zero_trust_domain": func() (func(*http.Request, ResumeSubject) error, error) {
			return LocalResumeAuthorizer("local", spiffeid.TrustDomain{}, resumeIssuer, key, nil)
		},
		"no_issuer": func() (func(*http.Request, ResumeSubject) error, error) {
			return LocalResumeAuthorizer("local", td, "", key, nil)
		},
		"fake_issuer": func() (func(*http.Request, ResumeSubject) error, error) {
			return LocalResumeAuthorizer("local", td, wim.FakeIssuerURI, key, nil)
		},
		"nil_key": func() (func(*http.Request, ResumeSubject) error, error) {
			return LocalResumeAuthorizer("local", td, resumeIssuer, nil, nil)
		},
		"p384_key": func() (func(*http.Request, ResumeSubject) error, error) {
			return LocalResumeAuthorizer("local", td, resumeIssuer, p384, nil)
		},
	} {
		if authorize, err := build(); authorize != nil || err == nil {
			t.Fatalf("%s: authorizer built", name)
		}
	}
	if authorize, err := LocalResumeAuthorizer("local", td, resumeIssuer, key, nil); authorize == nil || err != nil {
		t.Fatalf("local: %v", err)
	}
}

// TestLocalResumeAuthorizerMintsForTheSubjectOnly: the token is an agent SVID for exactly
// the subject's tenant and principal, audience tool-gw, 60 seconds, which the gateway's
// verifier accepts and control-api's refuses. Nothing in the request changes the subject:
// forged identity headers, an existing Authorization, the URL and the body are ignored or
// replaced. A subject that is not an agent, whose recorded requester is not the stored
// envelope's principal (review F1, the mint-time layer), or that is not a pair of
// UUIDv7 ids, gets no credential.
func TestLocalResumeAuthorizerMintsForTheSubjectOnly(t *testing.T) {
	key := resumeKey(t)
	td := spiffeid.RequireTrustDomainFromString(resumeTD)
	// The wall clock (truncated): go-spiffe checks expiry against it as well as the verifier.
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	authorize, err := LocalResumeAuthorizer("local", td, resumeIssuer, key, clock)
	if err != nil {
		t.Fatal(err)
	}
	const other = "01999999-0000-7000-8000-0000000000e1"
	subject := ResumeSubject{TenantID: unitTenant, PrincipalID: unitRequester, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		RequesterPrincipalID: unitRequester, RequesterPrincipalType: principalTypeAgent}

	// A request stuffed with everything a caller could try to steer the identity with.
	body := `{"envelope":{"tenant_id":"` + unitOther + `","principal":{"id":"` + other + `","type":"PRINCIPAL_TYPE_V1_AGENT"}}}`
	req := httptest.NewRequest(http.MethodPost, "http://tool-gw:8443/v1/tool-gateway/invoke?tenant="+unitOther+"&agent="+other, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer forged.by.caller")
	req.Header.Add("Authorization", "Bearer second.forged.value")
	for _, h := range []string{"X-Ent-Local-Tenant", "X-Ent-Service-Tenant", "X-Tenant-Id"} {
		req.Header.Set(h, unitOther)
	}
	for _, h := range []string{"X-Ent-Local-Principal", "X-Agent-Id", "X-Forwarded-User"} {
		req.Header.Set(h, other)
	}
	if err = authorize(req, subject); err != nil {
		t.Fatal(err)
	}
	token := bearerOf(t, req)
	id, err := verifierFor(t, key, "tool-gw", clock).VerifyJWT(token)
	if err != nil {
		t.Fatalf("the gateway verifier rejected the minted token: %v", err)
	}
	if id.Workload != (wim.WorkloadID{TenantID: unitTenant, AgentID: unitRequester}) || id.Issuer != resumeIssuer ||
		id.ExpiresAt.Sub(id.IssuedAt) != 60*time.Second || !id.IssuedAt.Equal(now) {
		t.Fatalf("identity = %+v", id)
	}
	if id.SPIFFEID != "spiffe://"+resumeTD+"/tenant/"+unitTenant+"/agent/"+unitRequester {
		t.Fatalf("subject = %s", id.SPIFFEID)
	}
	if LocalResumeTokenTTL > 60*time.Second || LocalResumeAudience != "tool-gw" {
		t.Fatalf("ttl %s audience %s", LocalResumeTokenTTL, LocalResumeAudience)
	}
	if _, err = verifierFor(t, key, "control-api", clock).VerifyJWT(token); !errors.Is(err, wim.ErrAudience) {
		t.Fatalf("a control-api verifier answered %v for a resume token", err)
	}
	// After 60 seconds it is expired.
	if _, err = verifierFor(t, key, "tool-gw", func() time.Time { return now.Add(60 * time.Second) }).VerifyJWT(token); !errors.Is(err, wim.ErrExpired) {
		t.Fatalf("at 60 s: %v", err)
	}
	// The body was not read or changed.
	if raw, _ := io.ReadAll(req.Body); string(raw) != body {
		t.Fatal("the authorizer touched the request body")
	}
	// The claims name nothing but the subject.
	claims, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil || strings.Contains(string(claims), unitOther) || strings.Contains(string(claims), other) {
		t.Fatalf("claims carry request data: %s", claims)
	}

	// Each subject gets its own identity, whatever the previous one was.
	for _, s := range []ResumeSubject{
		{TenantID: unitOther, PrincipalID: other, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RequesterPrincipalID: other, RequesterPrincipalType: principalTypeAgent},
		{TenantID: unitTenant, PrincipalID: other, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RequesterPrincipalID: other, RequesterPrincipalType: principalTypeAgent},
	} {
		r := httptest.NewRequest(http.MethodPost, "http://tool-gw:8443/v1/tool-gateway/invoke", nil)
		if err = authorize(r, s); err != nil {
			t.Fatal(err)
		}
		got, err := verifierFor(t, key, "tool-gw", clock).VerifyJWT(bearerOf(t, r))
		if err != nil || got.Workload != (wim.WorkloadID{TenantID: s.TenantID, AgentID: s.PrincipalID}) {
			t.Fatalf("subject %+v minted %+v (%v)", s, got.Workload, err)
		}
	}

	// Not an agent: no credential, and a caller-set Authorization is removed.
	for _, kind := range []platformv1.PrincipalTypeV1{platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED, platformv1.PrincipalTypeV1(99)} {
		r := httptest.NewRequest(http.MethodPost, "http://tool-gw:8443/v1/tool-gateway/invoke", nil)
		r.Header.Set("Authorization", "Bearer forged.by.caller")
		if err = authorize(r, ResumeSubject{TenantID: unitTenant, PrincipalID: unitRequester, PrincipalType: kind, RequesterPrincipalID: unitRequester}); err != nil {
			t.Fatalf("type %v: %v", kind, err)
		}
		if len(r.Header.Values("Authorization")) != 0 {
			t.Fatalf("type %v: a credential was sent", kind)
		}
	}
	// An AGENT-typed envelope whose principal is not the approval row's recorded requester:
	// no credential either, for the envelope's principal or for the requester, and a
	// caller-set Authorization is removed. The request leaves as it would without the key.
	for name, s := range map[string]ResumeSubject{
		"another_requester": {TenantID: unitTenant, PrincipalID: unitRequester, RequesterPrincipalID: other},
		"no_requester":      {TenantID: unitTenant, PrincipalID: unitRequester},
		"case_differs":      {TenantID: unitTenant, PrincipalID: unitRequester, RequesterPrincipalID: strings.ToUpper(unitRequester)},
		"requester_only":    {TenantID: unitTenant, RequesterPrincipalID: unitRequester},
		// the recorded requester type must be agent; a user's or an unrecorded
		// (pre-0029) row gets none even with matching ids.
		"recorded_user":    {TenantID: unitTenant, PrincipalID: unitRequester, RequesterPrincipalID: unitRequester, RequesterPrincipalType: "user"},
		"recorded_unknown": {TenantID: unitTenant, PrincipalID: unitRequester, RequesterPrincipalID: unitRequester},
	} {
		s.PrincipalType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
		r := httptest.NewRequest(http.MethodPost, "http://tool-gw:8443/v1/tool-gateway/invoke", nil)
		r.Header.Set("Authorization", "Bearer forged.by.caller")
		if err = authorize(r, s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(r.Header.Values("Authorization")) != 0 {
			t.Fatalf("%s: a credential was sent for a subject the requester does not match", name)
		}
	}
	// An agent subject that is not two UUIDv7 ids: an error without token or key material.
	for _, s := range []ResumeSubject{
		{TenantID: "", PrincipalID: unitRequester}, {TenantID: unitTenant, PrincipalID: ""}, {TenantID: "acme", PrincipalID: unitRequester},
		{TenantID: unitTenant, PrincipalID: "agent/../../tenant/" + unitOther}, {TenantID: unitTenant, PrincipalID: strings.ToUpper(unitRequester)},
		{TenantID: unitTenant, PrincipalID: "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d"},
	} {
		s.PrincipalType, s.RequesterPrincipalID, s.RequesterPrincipalType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, s.PrincipalID, principalTypeAgent
		r := httptest.NewRequest(http.MethodPost, "http://tool-gw:8443/v1/tool-gateway/invoke", nil)
		r.Header.Set("Authorization", "Bearer forged.by.caller")
		err := authorize(r, s)
		if err == nil || len(r.Header.Values("Authorization")) != 0 {
			t.Fatalf("subject %+v: minted or kept a credential (%v)", s, err)
		}
		if strings.Contains(err.Error(), "eyJ") || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("error text: %v", err)
		}
	}
	if err = authorize(nil, subject); err == nil {
		t.Fatal("nil request accepted")
	}
}

// TestLocalResumeThroughTheGatewayClient: HTTPGateway.Resume with the authorizer sends the
// subject's bearer together with the one-shot capability token header.
func TestLocalResumeThroughTheGatewayClient(t *testing.T) {
	key := resumeKey(t)
	td := spiffeid.RequireTrustDomainFromString(resumeTD)
	authorize, err := LocalResumeAuthorizer("local", td, resumeIssuer, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	base, err := NewHTTPGateway(server.URL+"/v1/tool-gateway/invoke", server.Client(), func(*http.Request) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	subject := ResumeSubject{TenantID: unitTenant, PrincipalID: unitRequester, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		RequesterPrincipalID: unitRequester, RequesterPrincipalType: principalTypeAgent}
	if _, err = base.WithSubjectAuthorizer(authorize).Resume(context.Background(), ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "hitl1.x.y"}); err != nil {
		t.Fatal(err)
	}
	values := got.Values("Authorization")
	if len(values) != 1 || got.Get(TokenHeader) != "hitl1.x.y" {
		t.Fatalf("headers = %d Authorization values, capability header %q", len(values), got.Get(TokenHeader))
	}
	id, err := verifierFor(t, key, "tool-gw", nil).VerifyJWT(strings.TrimPrefix(values[0], "Bearer "))
	if err != nil || id.Workload != (wim.WorkloadID{TenantID: unitTenant, AgentID: unitRequester}) {
		t.Fatalf("identity = %+v (%v)", id.Workload, err)
	}
	// Without the authorizer (every other environment, and local without the key) the same
	// call carries no Authorization at all: today's behaviour.
	if _, err = base.Resume(context.Background(), ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "hitl1.x.y"}); err != nil || len(got.Values("Authorization")) != 0 {
		t.Fatalf("plain resume sent a credential (%v)", err)
	}
}
