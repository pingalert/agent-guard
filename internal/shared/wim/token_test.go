package wim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Unit tests for the SPIFFE ID contract, the SVID/token verification policy (expiry,
// clock skew, lifetime cap, issuer, audience, trust domain, path, tenant) and the
// rotation policy. Hosted-style verifiers here use test-only CA/JWT authorities (never
// FakeIssuer), so they exercise the same code path SPIRE SVIDs take in production.

const (
	tenantOne = "01999999-0000-7000-8000-000000000001"
	tenantTwo = "01999999-0000-7000-8000-000000000002"
	agentOne  = "01999999-0000-7000-8000-0000000000e7"
	spireIss  = "https://spire.platform.local"
	gwAud     = "tool-gw"
)

var platformTD = spiffeid.RequireTrustDomainFromString(TrustDomainName)

func workloadOne() WorkloadID { return WorkloadID{TenantID: tenantOne, AgentID: agentOne} }

// testAuthority is a hosted-style trust anchor: an X.509 CA plus a JWT signing key, both
// published through ordinary go-spiffe bundles (no local-only marker).
type testAuthority struct {
	td     spiffeid.TrustDomain
	caKey  *ecdsa.PrivateKey
	ca     *x509.Certificate
	jwtKey *ecdsa.PrivateKey
	kid    string
	x509   *x509bundle.Bundle
	jwt    *jwtbundle.Bundle
}

func newTestAuthority(t testing.TB, td spiffeid.TrustDomain) *testAuthority {
	t.Helper()
	caKey := mustKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"SPIFFE"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs: []*url.URL{{Scheme: "spiffe", Host: td.Name()}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	a := &testAuthority{td: td, caKey: caKey, ca: ca, jwtKey: mustKey(t), kid: "test-jwt-authority"}
	a.x509 = x509bundle.FromX509Authorities(td, []*x509.Certificate{ca})
	a.jwt = jwtbundle.New(td)
	a.jwt.AddJWTAuthority(a.kid, &a.jwtKey.PublicKey)
	return a
}

// bundles implements Bundles over the authority's two bundles.
func (a *testAuthority) bundles() Bundles { return staticBundles{x509: a.x509, jwt: a.jwt} }

type staticBundles struct {
	x509 *x509bundle.Bundle
	jwt  *jwtbundle.Bundle
}

func (s staticBundles) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	if s.x509 == nil || s.x509.TrustDomain() != td {
		return nil, errors.New("no x509 bundle")
	}
	return s.x509, nil
}

func (s staticBundles) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	if s.jwt == nil || s.jwt.TrustDomain() != td {
		return nil, errors.New("no jwt bundle")
	}
	return s.jwt, nil
}

// leaf issues an X.509-SVID for the SPIFFE ID uri valid over [notBefore, notAfter).
func (a *testAuthority) leaf(t testing.TB, uri string, notBefore, notAfter time.Time) []*x509.Certificate {
	t.Helper()
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	key := mustKey(t)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: notBefore, NotAfter: notAfter, URIs: []*url.URL{parsed},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.ca, &key.PublicKey, a.caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return []*x509.Certificate{cert}
}

// token signs claims with the authority's JWT key (ES256, kid header).
func (a *testAuthority) token(t testing.TB, claims map[string]any) string {
	t.Helper()
	tok, err := signES256(a.jwtKey, a.kid, claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func mustKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// hostedPolicy is the staging-style policy: SPIRE issuer, tool-gw audience, 900s cap.
func hostedPolicy(environment string, now func() time.Time) Policy {
	return Policy{Environment: environment, TrustDomain: platformTD, Audience: gwAud, Issuer: spireIss,
		MaxLifetime: MaxTokenLifetime, ClockSkew: DefaultClockSkew, Now: now}
}

func newHostedVerifier(t testing.TB, a *testAuthority, now func() time.Time) *Verifier {
	t.Helper()
	v, err := NewVerifier(hostedPolicy("staging", now), a.bundles())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func agentURI(tenant, agent string) string {
	return "spiffe://platform.local/tenant/" + tenant + "/agent/" + agent
}

// claimsAt is a valid JWT-SVID claim set issued at iat for ttl.
func claimsAt(iat time.Time, ttl time.Duration) map[string]any {
	return map[string]any{
		"sub": agentURI(tenantOne, agentOne), "aud": []any{gwAud}, "iss": spireIss,
		"iat": iat.Unix(), "exp": iat.Add(ttl).Unix(),
	}
}

func assertReason(t testing.TB, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("verification succeeded, want %v", want)
	}
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("error %v does not wrap ErrUnverified", err)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestSPIFFEIDRoundTrip(t *testing.T) {
	id, err := AgentSPIFFEID(platformTD, tenantOne, agentOne)
	if err != nil {
		t.Fatal(err)
	}
	if got := id.String(); got != agentURI(tenantOne, agentOne) {
		t.Fatalf("SPIFFE ID = %q", got)
	}
	w, err := ParseWorkloadID(id, platformTD)
	if err != nil || w != workloadOne() {
		t.Fatalf("ParseWorkloadID = %+v, %v", w, err)
	}
	if got, err := w.SPIFFEID(platformTD); err != nil || got != id {
		t.Fatalf("WorkloadID.SPIFFEID = %v, %v", got, err)
	}
	for _, bad := range [][2]string{{"", agentOne}, {tenantOne, ""}, {"01999999-0000-7000-8000-0000000000AA", agentOne},
		{tenantOne, "01999999-0000-4000-8000-0000000000e7"}, {"../x", agentOne}} {
		if _, err := AgentSPIFFEID(platformTD, bad[0], bad[1]); !errors.Is(err, ErrWrongPath) {
			t.Fatalf("AgentSPIFFEID(%q, %q) err = %v, want ErrWrongPath", bad[0], bad[1], err)
		}
	}
	if _, err := AgentSPIFFEID(spiffeid.TrustDomain{}, tenantOne, agentOne); !errors.Is(err, ErrWrongTrustDomain) {
		t.Fatalf("zero trust domain err = %v", err)
	}
}

func TestSPIFFEIDRejectsForeignOrMalformedPaths(t *testing.T) {
	cases := map[string]error{
		"spiffe://evil.local/tenant/" + tenantOne + "/agent/" + agentOne:                        ErrWrongTrustDomain,
		"spiffe://platform.local.evil/tenant/" + tenantOne + "/agent/" + agentOne:               ErrWrongTrustDomain,
		"spiffe://platform.local/tenant/" + tenantOne + "/agent/" + agentOne + "/extra":         ErrWrongPath,
		"spiffe://platform.local/tenant/" + tenantOne:                                           ErrWrongPath,
		"spiffe://platform.local/tenant/" + tenantOne + "/user/" + agentOne:                     ErrWrongPath,
		"spiffe://platform.local/agent/" + agentOne + "/tenant/" + tenantOne:                    ErrWrongPath,
		"spiffe://platform.local/tenant/" + tenantOne + "/agent/not-a-uuid":                     ErrWrongPath,
		"spiffe://platform.local/tenant/01999999-0000-4000-8000-000000000001/agent/" + agentOne: ErrWrongPath,
		"spiffe://platform.local/tenants/" + tenantOne + "/agent/" + agentOne:                   ErrWrongPath,
		"spiffe://platform.local":                                   ErrWrongPath,
		"spiffe://platform.local/spire/agent/k8s_psat/cluster/node": ErrWrongPath,
	}
	for raw, want := range cases {
		id, err := spiffeid.FromString(raw)
		if err != nil {
			t.Fatalf("fixture %q: %v", raw, err)
		}
		if _, err := ParseWorkloadID(id, platformTD); !errors.Is(err, want) {
			t.Errorf("ParseWorkloadID(%q) err = %v, want %v", raw, err, want)
		}
	}
}

// TestExpiredTokenRejected: an expired JWT-SVID or X.509-SVID (now >= exp, including the
// exact expiry instant and an expired intermediate) is rejected; a current one verifies.
func TestExpiredTokenRejected(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().Truncate(time.Second)
	v := newHostedVerifier(t, a, func() time.Time { return now })

	current := a.token(t, claimsAt(now.Add(-time.Minute), 5*time.Minute))
	if id, err := v.VerifyJWT(current); err != nil || id.Workload != workloadOne() || id.Kind != KindJWT {
		t.Fatalf("current JWT-SVID rejected: %+v %v", id, err)
	}
	expired := a.token(t, claimsAt(now.Add(-10*time.Minute), 5*time.Minute))
	_, err := v.VerifyJWT(expired)
	assertReason(t, err, ErrExpired)

	atExpiry := a.token(t, claimsAt(now.Add(-5*time.Minute), 5*time.Minute))
	_, err = v.VerifyJWT(atExpiry)
	assertReason(t, err, ErrExpired)

	leaf := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(-2*time.Minute), now.Add(8*time.Minute))
	id, err := v.VerifyX509(leaf)
	if err != nil || id.Workload != workloadOne() || id.Kind != KindX509 || !id.ExpiresAt.Equal(leaf[0].NotAfter) {
		t.Fatalf("current X.509-SVID rejected: %+v %v", id, err)
	}
	old := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(-12*time.Minute), now.Add(-2*time.Minute))
	_, err = v.VerifyX509(old)
	assertReason(t, err, ErrExpired)
	edge := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(-10*time.Minute), now)
	_, err = v.VerifyX509(edge)
	assertReason(t, err, ErrExpired)

	// A chain whose intermediate CA has expired is expired (not merely unverifiable).
	interKey := mustKey(t)
	interTmpl := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "expired intermediate"},
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Minute), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{{Scheme: "spiffe", Host: TrustDomainName}}}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, a.ca, &interKey.PublicKey, a.caKey)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(interDER)
	leafKey := mustKey(t)
	u, _ := url.Parse(agentURI(tenantOne, agentOne))
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(100), URIs: []*url.URL{u},
		NotBefore: now.Add(-2 * time.Minute), NotAfter: now.Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature},
		inter, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	viaInter, _ := x509.ParseCertificate(leafDER)
	_, err = v.VerifyX509([]*x509.Certificate{viaInter, inter})
	assertReason(t, err, ErrExpired)

	// An identity verified earlier is expired once the clock passes its expiry (the
	// gateway re-checks before execute).
	later := now.Add(9 * time.Minute)
	v2 := newHostedVerifier(t, a, func() time.Time { return later })
	assertReason(t, v2.Check(id), ErrExpired)
	if err := v.Check(id); err != nil {
		t.Fatalf("Check before expiry: %v", err)
	}
	assertReason(t, v.Check(Identity{}), ErrMalformed)
}

// TestLongLivedStaticKeyRejected: tokens with exp-iat > 900s, a missing iat/exp/issuer,
// and opaque static API keys are refused; the policy cap itself cannot exceed 900s.
func TestLongLivedStaticKeyRejected(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().Truncate(time.Second)
	v := newHostedVerifier(t, a, func() time.Time { return now })

	if _, err := v.VerifyJWT(a.token(t, claimsAt(now, MaxTokenLifetime))); err != nil {
		t.Fatalf("900s token rejected: %v", err)
	}
	_, err := v.VerifyJWT(a.token(t, claimsAt(now, MaxTokenLifetime+time.Second)))
	assertReason(t, err, ErrLongLived)
	_, err = v.VerifyJWT(a.token(t, claimsAt(now.Add(-time.Hour), 365*24*time.Hour)))
	assertReason(t, err, ErrLongLived)

	noIat := claimsAt(now, time.Minute)
	delete(noIat, "iat")
	_, err = v.VerifyJWT(a.token(t, noIat))
	assertReason(t, err, ErrLongLived)
	noExp := claimsAt(now, time.Minute)
	delete(noExp, "exp")
	_, err = v.VerifyJWT(a.token(t, noExp))
	assertReason(t, err, ErrLongLived)
	noIss := claimsAt(now, time.Minute)
	delete(noIss, "iss")
	_, err = v.VerifyJWT(a.token(t, noIss))
	assertReason(t, err, ErrMissingIssuer)
	emptyIss := claimsAt(now, time.Minute)
	emptyIss["iss"] = ""
	_, err = v.VerifyJWT(a.token(t, emptyIss))
	assertReason(t, err, ErrMissingIssuer)
	otherIss := claimsAt(now, time.Minute)
	otherIss["iss"] = "https://attacker.example"
	_, err = v.VerifyJWT(a.token(t, otherIss))
	assertReason(t, err, ErrWrongIssuer)

	for _, key := range []string{"sk_live_0123456789abcdef", "agent-api-key-7f3a", "ghp_abcdefabcdefabcdef", "a.b", "Zm9v"} {
		_, err = v.VerifyJWT(key)
		assertReason(t, err, ErrStaticKey)
	}
	for _, junk := range []string{"", "a.b.c", "!!.??.**", strings.Repeat("a", MaxTokenBytes+1)} {
		_, err = v.VerifyJWT(junk)
		assertReason(t, err, ErrMalformed)
	}

	long := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(-time.Minute), now.Add(MaxTokenLifetime))
	_, err = v.VerifyX509(long)
	assertReason(t, err, ErrLongLived)

	for _, lifetime := range []time.Duration{0, -time.Second, MaxTokenLifetime + time.Second, 24 * time.Hour} {
		p := hostedPolicy("staging", nil)
		p.MaxLifetime = lifetime
		if _, err := NewVerifier(p, a.bundles()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("MaxLifetime %v accepted: %v", lifetime, err)
		}
	}
}

// TestClockSkewPolicy: iat/nbf up to ClockSkew in the future are tolerated, beyond it the
// credential is not yet valid; expiry gets no skew; the skew policy is capped at 60s.
func TestClockSkewPolicy(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().Truncate(time.Second)
	v := newHostedVerifier(t, a, func() time.Time { return now })

	if _, err := v.VerifyJWT(a.token(t, claimsAt(now.Add(DefaultClockSkew), time.Minute))); err != nil {
		t.Fatalf("iat at the skew bound rejected: %v", err)
	}
	_, err := v.VerifyJWT(a.token(t, claimsAt(now.Add(DefaultClockSkew+time.Second), time.Minute)))
	assertReason(t, err, ErrNotYetValid)
	nbf := claimsAt(now, 2*time.Minute)
	nbf["nbf"] = now.Add(DefaultClockSkew + time.Second).Unix()
	_, err = v.VerifyJWT(a.token(t, nbf))
	assertReason(t, err, ErrNotYetValid)

	early := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(DefaultClockSkew+time.Second), now.Add(5*time.Minute))
	_, err = v.VerifyX509(early)
	assertReason(t, err, ErrNotYetValid)
	tolerated := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(DefaultClockSkew), now.Add(5*time.Minute))
	if _, err := v.VerifyX509(tolerated); err != nil {
		t.Fatalf("NotBefore at the skew bound rejected: %v", err)
	}

	for _, skew := range []time.Duration{-time.Second, MaxClockSkew + time.Second} {
		p := hostedPolicy("staging", nil)
		p.ClockSkew = skew
		if _, err := NewVerifier(p, a.bundles()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("ClockSkew %v accepted: %v", skew, err)
		}
	}
}

// TestAudienceTrustDomainAndTenantBinding: audience must be exactly the gateway; the
// SPIFFE ID must be in the configured trust domain with the tenant/agent path; a
// tenant_id claim that disagrees with the path is a cross-tenant identity.
func TestAudienceTrustDomainAndTenantBinding(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().Truncate(time.Second)
	v := newHostedVerifier(t, a, func() time.Time { return now })

	wrongAud := claimsAt(now, time.Minute)
	wrongAud["aud"] = []any{"control-api"}
	_, err := v.VerifyJWT(a.token(t, wrongAud))
	assertReason(t, err, ErrAudience)
	multiAud := claimsAt(now, time.Minute)
	multiAud["aud"] = []any{gwAud, "control-api"}
	_, err = v.VerifyJWT(a.token(t, multiAud))
	assertReason(t, err, ErrAudience)
	stringAud := claimsAt(now, time.Minute)
	stringAud["aud"] = gwAud
	if _, err := v.VerifyJWT(a.token(t, stringAud)); err != nil {
		t.Fatalf("single string audience rejected: %v", err)
	}
	noAud := claimsAt(now, time.Minute)
	delete(noAud, "aud")
	_, err = v.VerifyJWT(a.token(t, noAud))
	assertReason(t, err, ErrAudience)

	foreign := newTestAuthority(t, spiffeid.RequireTrustDomainFromString("evil.local"))
	foreignClaims := claimsAt(now, time.Minute)
	foreignClaims["sub"] = "spiffe://evil.local/tenant/" + tenantOne + "/agent/" + agentOne
	_, err = v.VerifyJWT(foreign.token(t, foreignClaims))
	assertReason(t, err, ErrWrongTrustDomain)
	_, err = v.VerifyX509(foreign.leaf(t, "spiffe://evil.local/tenant/"+tenantOne+"/agent/"+agentOne, now.Add(-time.Minute), now.Add(5*time.Minute)))
	assertReason(t, err, ErrWrongTrustDomain)

	badPath := claimsAt(now, time.Minute)
	badPath["sub"] = "spiffe://platform.local/tenant/" + tenantOne + "/service/" + agentOne
	_, err = v.VerifyJWT(a.token(t, badPath))
	assertReason(t, err, ErrWrongPath)
	_, err = v.VerifyX509(a.leaf(t, "spiffe://platform.local/node/agent", now.Add(-time.Minute), now.Add(5*time.Minute)))
	assertReason(t, err, ErrWrongPath)

	cross := claimsAt(now, time.Minute)
	cross["tenant_id"] = tenantTwo
	_, err = v.VerifyJWT(a.token(t, cross))
	assertReason(t, err, ErrCrossTenant)
	nonString := claimsAt(now, time.Minute)
	nonString["tenant_id"] = 7
	_, err = v.VerifyJWT(a.token(t, nonString))
	assertReason(t, err, ErrCrossTenant)
	same := claimsAt(now, time.Minute)
	same["tenant_id"] = tenantOne
	if _, err := v.VerifyJWT(a.token(t, same)); err != nil {
		t.Fatalf("matching tenant_id claim rejected: %v", err)
	}
}

// TestSignatureAndChainFailClosed: a token signed by an unknown key, a tampered payload,
// alg none/HS256, an unknown kid, a leaf from another CA, and a CA-flagged leaf all fail.
func TestSignatureAndChainFailClosed(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	now := time.Now().Truncate(time.Second)
	v := newHostedVerifier(t, a, func() time.Time { return now })

	impostor := newTestAuthority(t, platformTD)
	_, err := v.VerifyJWT(impostor.token(t, claimsAt(now, time.Minute)))
	assertReason(t, err, ErrBadSignature)

	good := a.token(t, claimsAt(now, time.Minute))
	parts := strings.Split(good, ".")
	tamperedClaims := claimsAt(now, time.Minute)
	tamperedClaims["sub"] = agentURI(tenantTwo, agentOne)
	forged := strings.Split(a.token(t, tamperedClaims), ".")[1]
	_, err = v.VerifyJWT(parts[0] + "." + forged + "." + parts[2])
	assertReason(t, err, ErrBadSignature)
	_, err = v.VerifyJWT(parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])))
	assertReason(t, err, ErrBadSignature)

	for _, header := range []string{`{"alg":"none","kid":"test-jwt-authority"}`, `{"alg":"HS256","kid":"test-jwt-authority"}`,
		`{"alg":"ES256"}`, `{"alg":"ES256","kid":"unknown"}`, `{"alg":"ES256","kid":"test-jwt-authority","typ":"at+jwt"}`} {
		_, err = v.VerifyJWT(b64(header) + "." + parts[1] + "." + parts[2])
		assertReason(t, err, ErrBadSignature)
	}

	_, err = v.VerifyX509(impostor.leaf(t, agentURI(tenantOne, agentOne), now.Add(-time.Minute), now.Add(5*time.Minute)))
	assertReason(t, err, ErrBadSignature)
	caLeaf := a.leaf(t, agentURI(tenantOne, agentOne), now.Add(-time.Minute), now.Add(5*time.Minute))[0]
	caTemplate := *caLeaf
	caTemplate.IsCA, caTemplate.KeyUsage = true, x509.KeyUsageCertSign
	caDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, a.ca, caLeaf.PublicKey, a.caKey)
	if err != nil {
		t.Fatal(err)
	}
	flagged, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.VerifyX509([]*x509.Certificate{flagged})
	assertReason(t, err, ErrBadSignature)
	_, err = v.VerifyX509([]*x509.Certificate{a.ca})
	assertReason(t, err, ErrWrongPath)
	_, err = v.VerifyX509(nil)
	assertReason(t, err, ErrMalformed)

	for _, err := range []error{ErrExpired, ErrBadSignature, ErrStaticKey} {
		if strings.Contains(err.Error(), good) || strings.Contains(err.Error(), parts[2]) {
			t.Fatal("error text leaks token material")
		}
	}
	if _, err = v.VerifyJWT(good); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
}

// TestRotationPolicy: RotationDue flips at half-life; across a rotation the old and new
// SVIDs are both accepted while current, and the old one is rejected once it expires
// while the new one is still accepted.
func TestRotationPolicy(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	start := time.Now().Truncate(time.Second)
	clock := start
	v := newHostedVerifier(t, a, func() time.Time { return clock })

	oldSVID := a.leaf(t, agentURI(tenantOne, agentOne), start, start.Add(10*time.Minute))
	oldID, err := v.VerifyX509(oldSVID)
	if err != nil {
		t.Fatal(err)
	}
	if oldID.RotationDue(start.Add(5*time.Minute - time.Second)) {
		t.Fatal("rotation due before half-life")
	}
	if !oldID.RotationDue(start.Add(5 * time.Minute)) {
		t.Fatal("rotation not due at half-life")
	}
	if (Identity{}).RotationDue(start) != true {
		t.Fatal("an unusable identity must always be due for rotation")
	}

	clock = start.Add(5 * time.Minute)
	newSVID := a.leaf(t, agentURI(tenantOne, agentOne), clock, clock.Add(10*time.Minute))
	newID, err := v.VerifyX509(newSVID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyX509(oldSVID); err != nil {
		t.Fatalf("old SVID rejected while still current: %v", err)
	}
	if newID.Serial == oldID.Serial || newID.Serial == "" {
		t.Fatal("rotated SVID must carry a new serial")
	}

	clock = start.Add(10 * time.Minute)
	_, err = v.VerifyX509(oldSVID)
	assertReason(t, err, ErrExpired)
	assertReason(t, v.Check(oldID), ErrExpired)
	if _, err := v.VerifyX509(newSVID); err != nil {
		t.Fatalf("rotated SVID rejected: %v", err)
	}
	if err := v.Check(newID); err != nil {
		t.Fatalf("rotated identity re-check failed: %v", err)
	}
}

func TestPolicyValidationFailsClosed(t *testing.T) {
	a := newTestAuthority(t, platformTD)
	mutate := map[string]func(*Policy){
		"unknown environment": func(p *Policy) { p.Environment = "production" },
		"empty environment":   func(p *Policy) { p.Environment = "" },
		"zero trust domain":   func(p *Policy) { p.TrustDomain = spiffeid.TrustDomain{} },
		"empty audience":      func(p *Policy) { p.Audience = "" },
		"empty issuer":        func(p *Policy) { p.Issuer = "" },
	}
	for name, fn := range mutate {
		p := hostedPolicy("staging", nil)
		fn(&p)
		if _, err := NewVerifier(p, a.bundles()); !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := NewVerifier(hostedPolicy("staging", nil), nil); !errors.Is(err, ErrPolicy) {
		t.Fatalf("nil bundles accepted: %v", err)
	}
	var nilVerifier *Verifier
	_, err := nilVerifier.VerifyJWT("a.b.c")
	assertReason(t, err, ErrMalformed)
	_, err = nilVerifier.VerifyX509(nil)
	assertReason(t, err, ErrMalformed)
	for _, env := range []string{"local", "ci", "staging", "prod", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"} {
		if _, err := NewVerifier(hostedPolicy(env, nil), a.bundles()); err != nil {
			t.Errorf("environment %s rejected: %v", env, err)
		}
	}
	for env, want := range map[string]bool{"staging": true, "prod": true, "prod-saas": true, "dedicated": true,
		"hybrid-control": true, "hybrid-dp": true, "local": false, "ci": false, "airgap": false, "": false} {
		if got := SPIRERequired(env); got != want {
			t.Errorf("SPIRERequired(%q) = %v", env, got)
		}
	}
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
